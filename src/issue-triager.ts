import { scanUntrustedTextForPromptInjection } from "./security-scanner.js";
import type { IssueKind, IssueTriageReport } from "./types.js";

export function triageIssue(input: {
  title: string;
  body: string;
  authorAssociation?: string;
}): IssueTriageReport {
  const combined = `${input.title}\n\n${input.body}`;
  const securityFindings = [
    ...scanUntrustedTextForPromptInjection(input.title, "ISSUE_TITLE"),
    ...scanUntrustedTextForPromptInjection(input.body, "ISSUE_BODY"),
  ];
  const promptInjectionDetected = securityFindings.length > 0;

  const hasStackTrace =
    /(?:Traceback \(most recent call last\)|at\s+[A-Za-z0-9_$.<>]+\s+\([^)]+:\d+:\d+\)|panic:\s+|Exception in thread|Error:\s+.+\n\s+at\s+)/.test(
      input.body
    );
  const hasCodeBlock = /```[\s\S]+?```/.test(input.body);
  const hasStepsToReproduce =
    /(?:steps?\s+to\s+reproduce|reproduction|how\s+to\s+reproduce|minimal\s+repro|复现步骤|重现步骤|\b1\.\s+.+\n\s*2\.\s+)/i.test(
      input.body
    );
  const hasExpectedBehavior =
    /(?:expected\s+behavio(?:u)?r|actual\s+behavio(?:u)?r|expected\s+result|期望结果|实际结果)/i.test(
      input.body
    );
  const hasEnvironmentInfo =
    /(?:node\s*[:v]?\s*\d+|python\s*[:v]?\s*3\.\d+|os\s*:|windows|ubuntu|macos|linux|darwin|browser\s*:|version\s*:\s*v?\d+\.\d+)/i.test(
      combined
    );

  const versionMatches = combined.match(/\bv?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\b/g) ?? [];
  const detectedVersions = [...new Set(versionMatches)].slice(0, 6);

  const fileMatches =
    combined.match(/\b(?:src|lib|dist|packages|cmd|internal|\.github)\/[A-Za-z0-9_./-]+\.[A-Za-z0-9]+\b/g) ??
    [];
  const referencedFiles = [...new Set(fileMatches)].slice(0, 10);

  let classification: IssueKind = "question";
  const lowerTitle = input.title.toLowerCase();
  const lowerCombined = combined.toLowerCase();

  const trimmedLength = combined.trim().length;
  if (
    trimmedLength < 15 ||
    /^(?:test|hello|asdf|123+|update|fix)$/i.test(input.title.trim()) ||
    /(?:buy\s+cheap|casino|crypto\s+airdrop|whatsapp\s+\+\d+)/i.test(combined)
  ) {
    classification = "spam-or-invalid";
  } else if (
    /\b(?:cve-\d{4}-\d+|rce|remote\s+code\s+execution|xss|sql\s+injection|ssrf|csrf|command\s+injection|path\s+traversal|privilege\s+escalation|security\s+vulnerability|auth\s+bypass|安全漏洞|越权|注入漏洞)\b/i.test(
      lowerCombined
    )
  ) {
    classification = "security-vulnerability";
  } else if (
    /\b(?:regression|broke\s+in|broken\s+since|worked\s+in\s+v?\d+|after\s+upgrading\s+to)\b/i.test(
      lowerCombined
    )
  ) {
    classification = "regression";
  } else if (
    /\b(?:memory\s+leak|high\s+cpu|latency|slow|performance|bottleneck|oom|out\s+of\s+memory|性能|内存泄漏)\b/i.test(
      lowerCombined
    )
  ) {
    classification = "performance";
  } else if (
    hasStackTrace ||
    /\b(?:bug|crash|error|exception|fail(?:s|ed|ing)?|broken|unexpected|typeerror|referenceerror|报错|崩溃|异常)\b/i.test(
      lowerTitle
    )
  ) {
    classification = "bug-report";
  } else if (
    /\b(?:feat(?:ure)?|request|proposal|rfc|enhancement|support\s+for|allow\s+to|add\s+option|功能请求|建议支持)\b/i.test(
      lowerCombined
    )
  ) {
    classification = "feature-request";
  } else if (/\b(?:docs?|readme|typo|documentation|tutorial|文档|拼写)\b/i.test(lowerTitle)) {
    classification = "documentation";
  }

  const requiresPrivateSecurityAdvisory = classification === "security-vulnerability";

  const isBugLike =
    classification === "bug-report" ||
    classification === "regression" ||
    classification === "performance";

  let reproductionScore = 0;
  const missingInformation: string[] = [];

  if (isBugLike) {
    if (hasStepsToReproduce) reproductionScore += 35;
    else missingInformation.push("Minimal steps or command sequence to reproduce the issue");

    if (hasCodeBlock || hasStackTrace) reproductionScore += 30;
    else missingInformation.push("Error log, stack trace, or minimal code snippet");

    if (hasEnvironmentInfo || detectedVersions.length > 0) reproductionScore += 20;
    else missingInformation.push("Package version, runtime version (e.g. Node/Python), and OS");

    if (hasExpectedBehavior) reproductionScore += 15;
    else missingInformation.push("Expected vs. actual behavior comparison");
  } else {
    reproductionScore = 100;
  }

  const reproductionStatus: IssueTriageReport["reproductionStatus"] = !isBugLike
    ? "not-applicable"
    : reproductionScore >= 75
      ? "complete"
      : reproductionScore >= 40
        ? "partial"
        : "missing";

  let priority: IssueTriageReport["priority"] = "P3";
  if (classification === "security-vulnerability") {
    priority = "P0";
  } else if (classification === "regression") {
    priority = "P1";
  } else if (classification === "bug-report" || classification === "performance") {
    priority = reproductionScore >= 65 ? "P1" : "P2";
  } else if (classification === "feature-request" || classification === "documentation") {
    priority = "P2";
  }

  const labels = new Set<string>([`kind/${classification}`, `priority/${priority}`]);
  if (requiresPrivateSecurityAdvisory) labels.add("security");
  if (promptInjectionDetected) labels.add("prompt-injection-alert");
  if (isBugLike && reproductionStatus === "missing") labels.add("needs-reproduction");
  if (isBugLike && reproductionStatus === "complete") labels.add("ready-for-maintainer");

  let draftMaintainerReply: string;
  if (requiresPrivateSecurityAdvisory) {
    draftMaintainerReply = [
      "Thank you for reporting a potential security concern.",
      "",
      "To protect downstream users before a patch is available, please **do not post exploit details publicly** in GitHub Issues. Kindly submit full reproduction details via our private GitHub Security Advisory channel as documented in `SECURITY.md`, and a maintainer will respond promptly.",
    ].join("\n");
  } else if (classification === "spam-or-invalid") {
    draftMaintainerReply =
      "Closing as invalid or insufficient detail. If you encountered a genuine issue, please open a new issue using our issue template with reproduction details.";
  } else if (isBugLike && missingInformation.length > 0) {
    draftMaintainerReply = [
      "Thanks for opening this issue! To help maintainers investigate and reproduce this efficiently, could you please share:",
      ...missingInformation.map((m) => `- ${m}`),
      "",
      "Once provided, we will prioritize triaging a fix.",
    ].join("\n");
  } else {
    draftMaintainerReply =
      "Thanks for the well-documented report! MaintGuard classified this item with sufficient context and queued it for maintainer review.";
  }

  return {
    classification,
    priority,
    reproductionScore,
    reproductionStatus,
    requiresPrivateSecurityAdvisory,
    promptInjectionDetected,
    suggestedLabels: [...labels],
    extractedSignals: {
      hasStackTrace,
      hasCodeBlock,
      hasStepsToReproduce,
      hasExpectedBehavior,
      hasEnvironmentInfo,
      detectedVersions,
      referencedFiles,
    },
    missingInformation,
    draftMaintainerReply,
    securityFindings,
  };
}
