export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type FindingCategory =
  | "prompt-injection"
  | "ci-workflow"
  | "supply-chain"
  | "secret-leak"
  | "code-execution"
  | "breaking-change"
  | "governance";

export interface SecurityFinding {
  ruleId: string;
  title: string;
  severity: Severity;
  category: FindingCategory;
  cwe?: string;
  file: string;
  line: number;
  endLine?: number;
  snippet: string;
  description: string;
  remediation: string;
  confidence: "high" | "medium" | "low";
}

export interface DiffLine {
  type: "add" | "delete" | "context";
  content: string;
  oldLineNumber: number | null;
  newLineNumber: number | null;
}

export interface DiffHunk {
  header: string;
  oldStart: number;
  oldLines: number;
  newStart: number;
  newLines: number;
  sectionContext?: string;
  lines: DiffLine[];
}

export interface SymbolChange {
  symbol: string;
  kind: "function" | "class" | "interface" | "type" | "const" | "method" | "export";
  changeType: "added" | "removed" | "modified";
  file: string;
  line: number;
  signatureBefore?: string;
  signatureAfter?: string;
  potentiallyBreaking: boolean;
}

export type SubsystemTag =
  | "ci-cd"
  | "dependencies"
  | "security-auth"
  | "public-api"
  | "core-logic"
  | "database-schema"
  | "tests"
  | "docs"
  | "config";

export interface ParsedFileDiff {
  oldPath: string;
  newPath: string;
  status: "added" | "modified" | "deleted" | "renamed";
  isBinary: boolean;
  oldMode?: string;
  newMode?: string;
  modeEscalatedToExecutable: boolean;
  additions: number;
  deletions: number;
  subsystems: SubsystemTag[];
  hunks: DiffHunk[];
  symbolChanges: SymbolChange[];
}

export interface ParsedDiff {
  files: ParsedFileDiff[];
  totalAdditions: number;
  totalDeletions: number;
  touchedSubsystems: SubsystemTag[];
  symbolChanges: SymbolChange[];
}

export type RiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface CodeOwnerMatch {
  pattern: string;
  owners: string[];
  matchedFiles: string[];
}

export interface PRReviewReport {
  riskScore: number;
  riskLevel: RiskLevel;
  sizeLabel: "size/XS" | "size/S" | "size/M" | "size/L" | "size/XL";
  suggestedLabels: string[];
  suggestedReviewers: string[];
  codeOwnerMatches: CodeOwnerMatch[];
  summary: {
    filesChanged: number;
    additions: number;
    deletions: number;
    subsystems: SubsystemTag[];
    breakingSymbolCount: number;
    securityFindingCount: number;
    hasTestsUpdated: boolean;
    needsTestsWarning: boolean;
  };
  riskDrivers: string[];
  breakingChanges: SymbolChange[];
  securityFindings: SecurityFinding[];
  sanitizedContextForAI: string;
  aiSynthesis?: AIMaintainerSynthesis;
}

export type IssueKind =
  | "security-vulnerability"
  | "bug-report"
  | "regression"
  | "feature-request"
  | "performance"
  | "documentation"
  | "question"
  | "spam-or-invalid";

export interface IssueTriageReport {
  classification: IssueKind;
  priority: "P0" | "P1" | "P2" | "P3";
  reproductionScore: number;
  reproductionStatus: "complete" | "partial" | "missing" | "not-applicable";
  requiresPrivateSecurityAdvisory: boolean;
  promptInjectionDetected: boolean;
  suggestedLabels: string[];
  extractedSignals: {
    hasStackTrace: boolean;
    hasCodeBlock: boolean;
    hasStepsToReproduce: boolean;
    hasExpectedBehavior: boolean;
    hasEnvironmentInfo: boolean;
    detectedVersions: string[];
    referencedFiles: string[];
  };
  missingInformation: string[];
  draftMaintainerReply: string;
  securityFindings: SecurityFinding[];
}

export interface ConventionalCommitEntry {
  sha: string;
  type: string;
  scope?: string;
  subject: string;
  body: string;
  breaking: boolean;
  breakingNote?: string;
  author?: string;
  prNumber?: string;
}

export interface ReleasePlanReport {
  currentVersion: string;
  nextVersion: string;
  bumpType: "major" | "minor" | "patch";
  bumpReasons: string[];
  silentBreakingWarnings: string[];
  stats: {
    totalCommits: number;
    features: number;
    fixes: number;
    securityFixes: number;
    breakingChanges: number;
  };
  commits: ConventionalCommitEntry[];
  changelogMarkdown: string;
}

export interface GovernanceCheckItem {
  id: string;
  title: string;
  category: "legal" | "security" | "community" | "automation" | "supply-chain";
  passed: boolean;
  weight: number;
  details: string;
  remediation?: string;
}

export interface GovernanceHealthReport {
  repoPath: string;
  score: number;
  grade: "A+" | "A" | "B" | "C" | "D";
  checks: GovernanceCheckItem[];
  workflowFindings: SecurityFinding[];
}

export interface AIMaintainerSynthesis {
  model: string;
  executiveSummary: string;
  architecturalRisks: string[];
  reviewChecklist: string[];
  suggestedContributorNote: string;
}
