#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { parseUnifiedDiff } from "./diff-parser.js";
import { auditRepositoryGovernance } from "./governance-auditor.js";
import { triageIssue } from "./issue-triager.js";
import { startMcpStdioServer } from "./mcp-server.js";
import { synthesizeWithOpenAI } from "./openai-client.js";
import { analyzePullRequestDiff, formatPRReviewMarkdown } from "./pr-analyzer.js";
import { generateReleasePlan, type RawCommitInput } from "./release-planner.js";
import { findingsToSarif } from "./sarif.js";
import {
  auditGitHubWorkflowContent,
  scanCodeLineRisks,
  scanParsedDiff,
  scanUntrustedTextForPromptInjection,
} from "./security-scanner.js";
import type { SecurityFinding, Severity } from "./types.js";

const VERSION = "0.2.0";

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function printHelp(): void {
  process.stdout.write(
    [
      `MaintGuard v${VERSION} — Security-First Maintainer Automation & MCP Firewall`,
      ``,
      `Usage:`,
      `  maintguard <command> [options]`,
      ``,
      `Commands:`,
      `  review     Analyze a PR git diff for blast radius, security findings, breaking symbols & CODEOWNERS`,
      `  scan       Scan a git diff, workflow folder, or source directory for security & prompt-injection risks`,
      `  triage     Classify an Issue markdown/JSON payload and check reproduction completeness`,
      `  release    Compute SemVer version bump, detect silent breaking changes & draft release notes`,
      `  health     Audit an open-source repository's governance & CI workflow security posture`,
      `  mcp        Start the Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio`,
      ``,
      `Options:`,
      `  --repo <dir>          Repository root directory (default: current directory)`,
      `  --diff-file <file>    Path to a unified diff file (instead of running git diff)`,
      `  --base <ref>          Base git ref for diff/release range (e.g. origin/main or v0.1.0)`,
      `  --head <ref>          Head git ref (default: HEAD)`,
      `  --path <path>         File or directory path for 'scan'`,
      `  --title <text>        PR or Issue title`,
      `  --body <text>         PR or Issue body text`,
      `  --body-file <file>    Read PR or Issue body from a file`,
      `  --current <semver>    Current version for 'release' (auto-detected from package.json if omitted)`,
      `  --format <fmt>        Output format: text | markdown | json | sarif (default: text)`,
      `  --fail-on <sev>       Exit with code 1 if findings >= severity (low | medium | high | critical)`,
      `  --ai                  Enrich PR review via OpenAI Responses API (requires OPENAI_API_KEY)`,
      `  --output <file>       Write output to file instead of stdout`,
      `  -h, --help            Show help`,
      `  -v, --version         Show version`,
      ``,
    ].join("\n")
  );
}

function parseFlags(argv: string[]): { command: string; flags: Record<string, string | boolean> } {
  const command = argv[0] && !argv[0].startsWith("-") ? argv[0] : "help";
  const startIndex = argv[0] && !argv[0].startsWith("-") ? 1 : 0;
  const flags: Record<string, string | boolean> = {};

  for (let i = startIndex; i < argv.length; i++) {
    const arg = argv[i] ?? "";
    if (arg === "-h" || arg === "--help") {
      flags.help = true;
    } else if (arg === "-v" || arg === "--version") {
      flags.version = true;
    } else if (arg === "--ai") {
      flags.ai = true;
    } else if (arg.startsWith("--")) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = true;
      }
    }
  }
  return { command, flags };
}

function runGit(repoDir: string, args: string[]): string {
  return execFileSync("git", args, {
    cwd: repoDir,
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  });
}

function resolveDiffText(repoDir: string, flags: Record<string, string | boolean>): string {
  if (typeof flags["diff-file"] === "string") {
    return fs.readFileSync(path.resolve(flags["diff-file"]), "utf8");
  }
  const base = typeof flags.base === "string" ? flags.base : undefined;
  const head = typeof flags.head === "string" ? flags.head : "HEAD";
  if (base) {
    return runGit(repoDir, ["diff", `${base}...${head}`]);
  }
  return runGit(repoDir, ["diff", "HEAD"]);
}

function readOptionalBody(flags: Record<string, string | boolean>): string | undefined {
  if (typeof flags["body-file"] === "string") {
    return fs.readFileSync(path.resolve(flags["body-file"]), "utf8");
  }
  if (typeof flags.body === "string") {
    return flags.body;
  }
  return undefined;
}

function writeOutput(content: string, flags: Record<string, string | boolean>): void {
  if (typeof flags.output === "string") {
    fs.writeFileSync(path.resolve(flags.output), content, "utf8");
  } else {
    process.stdout.write(content.endsWith("\n") ? content : `${content}\n`);
  }
}

function checkFailureGate(
  findings: SecurityFinding[],
  flags: Record<string, string | boolean>
): boolean {
  if (typeof flags["fail-on"] !== "string") return false;
  const thresholdKey = flags["fail-on"].toLowerCase() as Severity;
  const threshold = SEVERITY_RANK[thresholdKey] ?? SEVERITY_RANK.high;
  return findings.some((f) => SEVERITY_RANK[f.severity] >= threshold);
}

function walkFiles(targetPath: string, collected: string[] = []): string[] {
  const stat = fs.statSync(targetPath);
  if (stat.isFile()) {
    collected.push(targetPath);
    return collected;
  }
  for (const entry of fs.readdirSync(targetPath, { withFileTypes: true })) {
    if (
      entry.name === "node_modules" ||
      entry.name === ".git" ||
      entry.name === "dist" ||
      entry.name === "coverage"
    ) {
      continue;
    }
    const child = path.join(targetPath, entry.name);
    if (entry.isDirectory()) {
      walkFiles(child, collected);
    } else if (entry.isFile()) {
      collected.push(child);
    }
  }
  return collected;
}

async function main(): Promise<void> {
  const { command, flags } = parseFlags(process.argv.slice(2));

  if (flags.version) {
    process.stdout.write(`${VERSION}\n`);
    return;
  }
  if (flags.help || command === "help") {
    printHelp();
    return;
  }

  if (command === "mcp") {
    startMcpStdioServer();
    return;
  }

  const repoDir = path.resolve(typeof flags.repo === "string" ? flags.repo : ".");
  const format = typeof flags.format === "string" ? flags.format.toLowerCase() : "text";

  if (command === "review") {
    const diffText = resolveDiffText(repoDir, flags);
    const prTitle = typeof flags.title === "string" ? flags.title : undefined;
    const prBody = readOptionalBody(flags);

    let codeownersContent: string | undefined;
    for (const candidate of [".github/CODEOWNERS", "CODEOWNERS"]) {
      const full = path.join(repoDir, candidate);
      if (fs.existsSync(full)) {
        codeownersContent = fs.readFileSync(full, "utf8");
        break;
      }
    }

    const report = analyzePullRequestDiff(diffText, {
      prTitle,
      prBody,
      codeownersContent,
    });

    if (flags.ai) {
      report.aiSynthesis = await synthesizeWithOpenAI(report);
    }

    if (format === "json") {
      writeOutput(JSON.stringify(report, null, 2), flags);
    } else if (format === "sarif") {
      writeOutput(JSON.stringify(findingsToSarif(report.securityFindings, VERSION), null, 2), flags);
    } else {
      writeOutput(formatPRReviewMarkdown(report), flags);
    }

    if (checkFailureGate(report.securityFindings, flags)) {
      process.exitCode = 1;
    }
    return;
  }

  if (command === "scan") {
    const findings: SecurityFinding[] = [];
    const bodyText = readOptionalBody(flags);
    if (typeof flags.title === "string") {
      findings.push(...scanUntrustedTextForPromptInjection(flags.title, "TITLE"));
    }
    if (bodyText) {
      findings.push(...scanUntrustedTextForPromptInjection(bodyText, "BODY"));
    }

    if (typeof flags.path === "string") {
      const target = path.resolve(repoDir, flags.path);
      const files = walkFiles(target);
      for (const file of files) {
        const rel = path.relative(repoDir, file).replace(/\\/g, "/");
        const content = fs.readFileSync(file, "utf8");
        if (/^\.github\/workflows\/.+\.(yml|yaml)$/i.test(rel) || /\.(yml|yaml)$/i.test(rel)) {
          if (rel.includes("workflows") || path.basename(rel).startsWith("action.")) {
            findings.push(...auditGitHubWorkflowContent(content, rel));
          }
        }
        const isTest = /(^|\/)(test|tests|__tests__)\/|\.(test|spec)\./i.test(rel);
        const lines = content.replace(/\r\n/g, "\n").split("\n");
        for (let i = 0; i < lines.length; i++) {
          findings.push(...scanCodeLineRisks(lines[i] ?? "", rel, i + 1, isTest));
        }
      }
    } else if (flags["diff-file"] || flags.base) {
      const diffText = resolveDiffText(repoDir, flags);
      findings.push(...scanParsedDiff(parseUnifiedDiff(diffText)));
    }

    if (format === "sarif") {
      writeOutput(JSON.stringify(findingsToSarif(findings, VERSION), null, 2), flags);
    } else if (format === "json") {
      writeOutput(JSON.stringify({ count: findings.length, findings }, null, 2), flags);
    } else {
      const lines = [
        `MaintGuard Security Scan: ${findings.length} finding(s)`,
        ...findings.map(
          (f) =>
            `  [${f.severity.toUpperCase()}] ${f.ruleId} ${f.file}:${f.line} - ${f.title}\n    Remediation: ${f.remediation}`
        ),
      ];
      writeOutput(lines.join("\n"), flags);
    }

    if (checkFailureGate(findings, flags)) {
      process.exitCode = 1;
    }
    return;
  }

  if (command === "triage") {
    const title = typeof flags.title === "string" ? flags.title : "Untitled Issue";
    const body = readOptionalBody(flags) ?? "";
    const report = triageIssue({ title, body });

    if (format === "json") {
      writeOutput(JSON.stringify(report, null, 2), flags);
    } else {
      const text = [
        `MaintGuard Issue Triage`,
        `  Classification : ${report.classification} (${report.priority})`,
        `  Reproduction   : ${report.reproductionScore}/100 (${report.reproductionStatus})`,
        `  Labels         : ${report.suggestedLabels.join(", ")}`,
        `  Private Adv.   : ${report.requiresPrivateSecurityAdvisory ? "YES (Redirect to SECURITY.md)" : "No"}`,
        `  Prompt Inject. : ${report.promptInjectionDetected ? "DETECTED" : "Clean"}`,
        ``,
        `Draft Reply:`,
        report.draftMaintainerReply,
      ].join("\n");
      writeOutput(text, flags);
    }
    return;
  }

  if (command === "release") {
    let currentVersion = typeof flags.current === "string" ? flags.current : "0.1.0";
    const pkgPath = path.join(repoDir, "package.json");
    if (!flags.current && fs.existsSync(pkgPath)) {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as { version?: string };
      if (pkg.version) currentVersion = pkg.version;
    }

    const base = typeof flags.base === "string" ? flags.base : undefined;
    const head = typeof flags.head === "string" ? flags.head : "HEAD";
    const rangeSpec = base ? `${base}..${head}` : `-n 30`;
    const logArgs = base
      ? ["log", rangeSpec, "--pretty=format:%H%x1f%an%x1f%s%x1f%b%x1e"]
      : ["log", "-n", "30", "--pretty=format:%H%x1f%an%x1f%s%x1f%b%x1e"];

    const rawLog = runGit(repoDir, logArgs);
    const commits: RawCommitInput[] = rawLog
      .split("\x1e")
      .map((entry) => entry.trim())
      .filter(Boolean)
      .map((entry) => {
        const [sha, author, subject, body] = entry.split("\x1f");
        return {
          sha: sha ?? "0000000",
          author: author ?? "",
          subject: subject ?? "",
          body: body ?? "",
        };
      });

    const rangeDiffText = base ? runGit(repoDir, ["diff", `${base}...${head}`]) : undefined;
    const plan = generateReleasePlan({
      currentVersion,
      commits,
      rangeDiffText,
    });

    if (format === "json") {
      writeOutput(JSON.stringify(plan, null, 2), flags);
    } else {
      writeOutput(plan.changelogMarkdown, flags);
    }
    return;
  }

  if (command === "health") {
    const report = auditRepositoryGovernance(repoDir);
    if (format === "json") {
      writeOutput(JSON.stringify(report, null, 2), flags);
    } else {
      const lines = [
        `MaintGuard Repository Governance & Security Posture`,
        `  Repository : ${report.repoPath}`,
        `  Score      : ${report.score}/100 (Grade: ${report.grade})`,
        ``,
        ...report.checks.map(
          (c) =>
            `  [${c.passed ? "PASS" : "WARN"}] ${c.id} ${c.title} (${c.weight} pts) - ${c.details}`
        ),
      ];
      if (report.workflowFindings.length > 0) {
        lines.push(``, `  Workflow Security Warnings (${report.workflowFindings.length}):`);
        for (const wf of report.workflowFindings) {
          lines.push(`    - [${wf.severity.toUpperCase()}] ${wf.ruleId} ${wf.file}:${wf.line} ${wf.title}`);
        }
      }
      writeOutput(lines.join("\n"), flags);
    }
    return;
  }

  throw new Error(`Unknown command '${command}'. Run 'maintguard --help' for usage.`);
}

main().catch((err) => {
  process.stderr.write(
    `MaintGuard error: ${err instanceof Error ? err.message : String(err)}\n`
  );
  process.exitCode = 1;
});
