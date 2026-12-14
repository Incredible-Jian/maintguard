import { parseUnifiedDiff } from "./diff-parser.js";
import { sanitizeForAIContext, scanParsedDiff } from "./security-scanner.js";
import type {
  CodeOwnerMatch,
  PRReviewReport,
  RiskLevel,
  SecurityFinding,
} from "./types.js";

function computeSizeLabel(totalChurn: number): PRReviewReport["sizeLabel"] {
  if (totalChurn <= 30) return "size/XS";
  if (totalChurn <= 120) return "size/S";
  if (totalChurn <= 400) return "size/M";
  if (totalChurn <= 900) return "size/L";
  return "size/XL";
}

function globToRegExp(codeownersPattern: string): RegExp {
  let pat = codeownersPattern.trim();
  const anchoredToRoot = pat.startsWith("/");
  if (anchoredToRoot) pat = pat.slice(1);
  if (pat.endsWith("/")) pat = `${pat}**`;

  const escaped = pat
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, "__DOUBLE_STAR__")
    .replace(/\*/g, "[^/]*")
    .replace(/\?/g, "[^/]")
    .replace(/__DOUBLE_STAR__/g, ".*");

  return anchoredToRoot
    ? new RegExp(`^${escaped}$`)
    : new RegExp(`(?:^|/)${escaped}(?:$|/)`);
}

export function matchCodeOwners(
  codeownersContent: string,
  changedFiles: string[]
): { matches: CodeOwnerMatch[]; reviewers: string[] } {
  const rules: Array<{ pattern: string; regex: RegExp; owners: string[] }> = [];
  for (const rawLine of codeownersContent.replace(/\r\n/g, "\n").split("\n")) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const parts = line.split(/\s+/);
    const pattern = parts[0];
    const owners = parts.slice(1).filter((p) => p.startsWith("@") || p.includes("@"));
    if (pattern && owners.length > 0) {
      rules.push({ pattern, regex: globToRegExp(pattern), owners });
    }
  }

  const patternMatchedFiles = new Map<string, { owners: string[]; files: Set<string> }>();
  const reviewerSet = new Set<string>();

  for (const file of changedFiles) {
    const norm = file.replace(/\\/g, "/");
    // In GitHub CODEOWNERS, the last matching pattern takes precedence
    let matchedRule: { pattern: string; owners: string[] } | null = null;
    for (const rule of rules) {
      if (rule.regex.test(norm)) {
        matchedRule = rule;
      }
    }
    if (matchedRule) {
      const entry = patternMatchedFiles.get(matchedRule.pattern) ?? {
        owners: matchedRule.owners,
        files: new Set<string>(),
      };
      entry.files.add(norm);
      patternMatchedFiles.set(matchedRule.pattern, entry);
      for (const owner of matchedRule.owners) reviewerSet.add(owner);
    }
  }

  const matches: CodeOwnerMatch[] = [...patternMatchedFiles.entries()].map(
    ([pattern, data]) => ({
      pattern,
      owners: data.owners,
      matchedFiles: [...data.files],
    })
  );

  return { matches, reviewers: [...reviewerSet] };
}

function severityWeight(findings: SecurityFinding[]): number {
  let score = 0;
  for (const f of findings) {
    if (f.severity === "critical") score += 45;
    else if (f.severity === "high") score += 28;
    else if (f.severity === "medium") score += 14;
    else if (f.severity === "low") score += 6;
  }
  return score;
}

export function analyzePullRequestDiff(
  diffText: string,
  options?: {
    prTitle?: string;
    prBody?: string;
    codeownersContent?: string;
  }
): PRReviewReport {
  const parsed = parseUnifiedDiff(diffText);
  const securityFindings = scanParsedDiff(parsed, {
    prTitle: options?.prTitle,
    prBody: options?.prBody,
  });

  const breakingChanges = parsed.symbolChanges.filter((s) => s.potentiallyBreaking);
  const hasTestsUpdated = parsed.touchedSubsystems.includes("tests");
  const touchesProductionCode = parsed.touchedSubsystems.some((s) =>
    ["core-logic", "public-api", "security-auth", "database-schema"].includes(s)
  );
  const totalChurn = parsed.totalAdditions + parsed.totalDeletions;
  const needsTestsWarning =
    touchesProductionCode && !hasTestsUpdated && parsed.totalAdditions >= 15;

  const riskDrivers: string[] = [];
  let rawScore = 0;

  // 1. Security findings weight
  const secScore = severityWeight(securityFindings);
  if (secScore > 0) {
    rawScore += secScore;
    const critCount = securityFindings.filter((f) => f.severity === "critical").length;
    const highCount = securityFindings.filter((f) => f.severity === "high").length;
    riskDrivers.push(
      `Security & supply-chain scanner flagged ${securityFindings.length} finding(s) (${critCount} critical, ${highCount} high)`
    );
  }

  // 2. Subsystem blast-radius weights
  if (parsed.touchedSubsystems.includes("ci-cd")) {
    rawScore += 22;
    riskDrivers.push("Modifies CI/CD pipelines or GitHub Action definitions");
  }
  if (parsed.touchedSubsystems.includes("security-auth")) {
    rawScore += 20;
    riskDrivers.push("Touches authentication, authorization, or security-sensitive modules");
  }
  if (parsed.touchedSubsystems.includes("dependencies")) {
    rawScore += 14;
    riskDrivers.push("Modifies dependency manifests or lockfiles");
  }
  if (parsed.touchedSubsystems.includes("database-schema")) {
    rawScore += 18;
    riskDrivers.push("Alters database schema or migrations");
  }

  // 3. Public API breaking changes
  if (breakingChanges.length > 0) {
    rawScore += Math.min(30, 15 + breakingChanges.length * 5);
    riskDrivers.push(
      `Modifies or removes ${breakingChanges.length} exported public symbol signature(s)`
    );
  }

  // 4. Missing test coverage on non-trivial production code changes
  if (needsTestsWarning) {
    rawScore += 12;
    riskDrivers.push("Production code modified without accompanying test updates");
  }

  // 5. Diff size complexity
  if (totalChurn > 800) {
    rawScore += 15;
    riskDrivers.push(`Large change volume (${totalChurn} lines changed across ${parsed.files.length} files)`);
  } else if (totalChurn > 300) {
    rawScore += 8;
    riskDrivers.push(`Moderate-to-large change volume (${totalChurn} lines changed)`);
  }

  const riskScore = Math.min(100, rawScore);
  let riskLevel: RiskLevel = "LOW";
  if (
    riskScore >= 75 ||
    securityFindings.some((f) => f.severity === "critical")
  ) {
    riskLevel = "CRITICAL";
  } else if (
    riskScore >= 45 ||
    securityFindings.some((f) => f.severity === "high")
  ) {
    riskLevel = "HIGH";
  } else if (riskScore >= 20) {
    riskLevel = "MEDIUM";
  }

  const sizeLabel = computeSizeLabel(totalChurn);
  const labels = new Set<string>([sizeLabel]);
  if (securityFindings.length > 0) labels.add("security-review");
  if (securityFindings.some((f) => f.category === "prompt-injection")) {
    labels.add("prompt-injection-alert");
  }
  if (breakingChanges.length > 0) labels.add("breaking-change");
  if (parsed.touchedSubsystems.includes("ci-cd")) labels.add("area/ci-cd");
  if (parsed.touchedSubsystems.includes("dependencies")) labels.add("dependencies");
  if (parsed.touchedSubsystems.includes("docs") && parsed.touchedSubsystems.length === 1) {
    labels.add("documentation");
  }
  if (needsTestsWarning) labels.add("needs-tests");

  const changedPaths = parsed.files.map((f) =>
    f.newPath !== "/dev/null" ? f.newPath : f.oldPath
  );
  const ownerResolution = options?.codeownersContent
    ? matchCodeOwners(options.codeownersContent, changedPaths)
    : { matches: [], reviewers: [] };

  const sanitizedHeader = [
    options?.prTitle ? `Title: ${sanitizeForAIContext(options.prTitle)}` : "",
    options?.prBody ? `Description:\n${sanitizeForAIContext(options.prBody)}` : "",
  ]
    .filter(Boolean)
    .join("\n\n");

  const sanitizedDiffPreview = sanitizeForAIContext(
    diffText.length > 12000 ? `${diffText.slice(0, 12000)}\n...[TRUNCATED]` : diffText
  );

  return {
    riskScore,
    riskLevel,
    sizeLabel,
    suggestedLabels: [...labels],
    suggestedReviewers: ownerResolution.reviewers,
    codeOwnerMatches: ownerResolution.matches,
    summary: {
      filesChanged: parsed.files.length,
      additions: parsed.totalAdditions,
      deletions: parsed.totalDeletions,
      subsystems: parsed.touchedSubsystems,
      breakingSymbolCount: breakingChanges.length,
      securityFindingCount: securityFindings.length,
      hasTestsUpdated,
      needsTestsWarning,
    },
    riskDrivers,
    breakingChanges,
    securityFindings,
    sanitizedContextForAI: [sanitizedHeader, sanitizedDiffPreview]
      .filter(Boolean)
      .join("\n\n---\n\n"),
  };
}

export function formatPRReviewMarkdown(report: PRReviewReport): string {
  const badge =
    report.riskLevel === "CRITICAL"
      ? "CRITICAL"
      : report.riskLevel === "HIGH"
        ? "HIGH"
        : report.riskLevel === "MEDIUM"
          ? "MEDIUM"
          : "LOW";

  const lines: string[] = [
    `## MaintGuard Pull Request Audit`,
    ``,
    `| Metric | Value |`,
    `| :--- | :--- |`,
    `| **Risk Level** | **${badge}** (${report.riskScore}/100) |`,
    `| **Scope** | ${report.summary.filesChanged} file(s), \`+${report.summary.additions}\` / \`-${report.summary.deletions}\` (${report.sizeLabel}) |`,
    `| **Subsystems** | ${report.summary.subsystems.map((s) => `\`${s}\``).join(", ") || "none"} |`,
    `| **Suggested Labels** | ${report.suggestedLabels.map((l) => `\`${l}\``).join(", ")} |`,
  ];

  if (report.suggestedReviewers.length > 0) {
    lines.push(`| **CODEOWNERS** | ${report.suggestedReviewers.join(", ")} |`);
  }

  if (report.riskDrivers.length > 0) {
    lines.push(``, `### Risk Drivers`);
    for (const d of report.riskDrivers) {
      lines.push(`- ${d}`);
    }
  }

  if (report.securityFindings.length > 0) {
    lines.push(``, `### Security & Supply-Chain Findings (${report.securityFindings.length})`);
    for (const f of report.securityFindings) {
      lines.push(
        `- **[${f.severity.toUpperCase()}] \`${f.ruleId}\` ${f.title}** (\`${f.file}:${f.line}\`)`,
        `  - ${f.description}`,
        `  - *Remediation:* ${f.remediation}`
      );
    }
  } else {
    lines.push(
      ``,
      `### Security & Supply-Chain Findings`,
      `- No prompt-injection, workflow-injection, lifecycle-hook, or credential findings detected.`
    );
  }

  if (report.breakingChanges.length > 0) {
    lines.push(``, `### Public API / Breaking Symbol Alerts (${report.breakingChanges.length})`);
    for (const bc of report.breakingChanges) {
      lines.push(
        `- \`${bc.symbol}\` (${bc.kind}, **${bc.changeType}**) in \`${bc.file}:${bc.line}\``
      );
    }
  }

  if (report.aiSynthesis) {
    lines.push(
      ``,
      `### OpenAI Maintainer Co-Review (\`${report.aiSynthesis.model}\`)`,
      report.aiSynthesis.executiveSummary
    );
    if (report.aiSynthesis.architecturalRisks.length > 0) {
      lines.push(``, `**Architectural Considerations:**`);
      for (const r of report.aiSynthesis.architecturalRisks) {
        lines.push(`- ${r}`);
      }
    }
    if (report.aiSynthesis.reviewChecklist.length > 0) {
      lines.push(``, `**Maintainer Verification Checklist:**`);
      for (const item of report.aiSynthesis.reviewChecklist) {
        lines.push(`- [ ] ${item}`);
      }
    }
  }

  return lines.join("\n");
}
