import { parseUnifiedDiff } from "./diff-parser.js";
import {
  auditRepositoryGovernance,
  readSafeWorkflowFiles,
} from "./governance-auditor.js";
import { triageIssue } from "./issue-triager.js";
import { analyzePullRequestDiff, formatPRReviewMarkdown } from "./pr-analyzer.js";
import { generateReleasePlan, type RawCommitInput } from "./release-planner.js";
import { findingsToSarif } from "./sarif.js";
import {
  auditGitHubWorkflowContent,
  scanParsedDiff,
  scanUntrustedTextForPromptInjection,
} from "./security-scanner.js";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export interface McpToolAnnotations {
  title: string;
  readOnlyHint: boolean;
  destructiveHint: boolean;
  idempotentHint: boolean;
  openWorldHint: boolean;
}

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  outputSchema: Record<string, unknown>;
  annotations: McpToolAnnotations;
}

const SECURITY_FINDING_SCHEMA = {
  type: "object",
  required: ["ruleId", "title", "severity", "category", "file", "line", "snippet", "description", "remediation", "confidence"],
  properties: {
    ruleId: { type: "string", description: "Stable MaintGuard rule identifier (e.g. MG-PI-001, MG-CI-002)." },
    title: { type: "string" },
    severity: { type: "string", enum: ["info", "low", "medium", "high", "critical"] },
    category: { type: "string" },
    cwe: { type: "string" },
    file: { type: "string" },
    line: { type: "number" },
    snippet: { type: "string" },
    description: { type: "string" },
    remediation: { type: "string" },
    confidence: { type: "string", enum: ["high", "medium", "low"] },
  },
};

export const MCP_TOOLS: readonly McpToolDefinition[] = [
  {
    name: "maintguard_review_diff",
    description:
      "Perform a full read-only, offline PR review on a unified git diff: computes 0-100 riskScore (LOW-CRITICAL), detects breaking exported symbols, runs security/prompt-injection checks, and routes CODEOWNERS reviewers. Use this for holistic PR triage; use maintguard_scan_security instead when you only need raw security findings or SARIF 2.1.0 output. Optional prTitle/prBody enable metadata prompt-injection scanning, codeownersContent enables reviewer routing, and format switches text output between JSON (default) and Markdown while structuredContent always returns the full report.",
    inputSchema: {
      type: "object",
      required: ["diff"],
      properties: {
        diff: { type: "string", description: "Unified git diff string to analyze." },
        prTitle: { type: "string", description: "Optional PR title scanned for prompt-injection coercion." },
        prBody: { type: "string", description: "Optional PR description body scanned and scrubbed for prompt injection." },
        codeownersContent: {
          type: "string",
          description: "Optional raw .github/CODEOWNERS file contents used to populate suggestedReviewers.",
        },
        format: {
          type: "string",
          enum: ["json", "markdown"],
          default: "json",
          description: "Text output format: 'json' (default) or 'markdown' summary.",
        },
      },
    },
    outputSchema: {
      type: "object",
      required: [
        "riskScore",
        "riskLevel",
        "sizeLabel",
        "suggestedLabels",
        "suggestedReviewers",
        "summary",
        "riskDrivers",
        "breakingChanges",
        "securityFindings",
        "sanitizedContextForAI",
      ],
      properties: {
        riskScore: { type: "number", description: "Composite PR blast-radius score from 0 to 100." },
        riskLevel: { type: "string", enum: ["LOW", "MEDIUM", "HIGH", "CRITICAL"] },
        sizeLabel: { type: "string", enum: ["size/XS", "size/S", "size/M", "size/L", "size/XL"] },
        suggestedLabels: { type: "array", items: { type: "string" } },
        suggestedReviewers: { type: "array", items: { type: "string" } },
        summary: { type: "object" },
        riskDrivers: { type: "array", items: { type: "string" } },
        breakingChanges: { type: "array", items: { type: "object" } },
        securityFindings: { type: "array", items: SECURITY_FINDING_SCHEMA },
        sanitizedContextForAI: { type: "string" },
      },
    },
    annotations: {
      title: "Review Pull Request Diff",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "maintguard_scan_security",
    description:
      "Run a read-only, offline security scan on a unified git diff and/or untrusted PR/Issue text for Trojan Source Unicode, prompt injection, workflow pwn-requests, npm install hooks, and secret leaks. Use this instead of maintguard_review_diff when you need pure security findings or OASIS SARIF 2.1.0 output without PR blast-radius scoring, and instead of maintguard_triage_issue when you do not need issue classification. Provide diff, untrustedText, or both; returns { count, findings } by default or a SARIF 2.1.0 document when format='sarif'.",
    inputSchema: {
      type: "object",
      properties: {
        diff: { type: "string", description: "Optional unified git diff string to scan for code, CI, secret, and supply-chain risks." },
        untrustedText: {
          type: "string",
          description: "Optional untrusted PR/Issue text scanned for invisible Unicode and prompt-injection coercion.",
        },
        format: {
          type: "string",
          enum: ["json", "sarif"],
          default: "json",
          description: "Output format: 'json' ({ count, findings }, default) or 'sarif' (OASIS SARIF 2.1.0).",
        },
      },
    },
    outputSchema: {
      type: "object",
      description: "Returns { count, findings } when format='json', or an OASIS SARIF 2.1.0 log ({ $schema, version, runs }) when format='sarif'.",
      properties: {
        count: { type: "number", description: "Total findings count (format='json')." },
        findings: { type: "array", items: SECURITY_FINDING_SCHEMA, description: "Detected security findings (format='json')." },
        $schema: { type: "string", description: "SARIF schema URI (format='sarif')." },
        version: { type: "string", description: "SARIF version '2.1.0' (format='sarif')." },
        runs: { type: "array", items: { type: "object" }, description: "SARIF runs payload (format='sarif')." },
      },
    },
    annotations: {
      title: "Scan Diff & Text for Security Risks",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "maintguard_audit_workflows",
    description:
      "Audit GitHub Actions YAML workflows locally and read-only for pull_request_target pwn-requests, untrusted ${{ github.event.* }} shell injection, write-all tokens, and unpinned third-party actions. Use this for focused CI workflow auditing; use maintguard_audit_governance instead for a full 9-dimension repository governance scorecard. Pass workflowYaml (takes precedence, labeled by filePath) or repoPath (safely reads .github/workflows/*.yml inside repo root); returns { count, findings }.",
    inputSchema: {
      type: "object",
      properties: {
        repoPath: {
          type: "string",
          description: "Path to local repository root containing .github/workflows (used when workflowYaml is omitted).",
        },
        workflowYaml: {
          type: "string",
          description: "Optional inline workflow YAML content to audit directly without filesystem reads (takes precedence over repoPath).",
        },
        filePath: {
          type: "string",
          default: ".github/workflows/inline.yml",
          description: "Virtual file path label attached to findings when auditing inline workflowYaml.",
        },
      },
    },
    outputSchema: {
      type: "object",
      required: ["count", "findings"],
      properties: {
        count: { type: "number", description: "Total workflow security findings detected." },
        findings: { type: "array", items: SECURITY_FINDING_SCHEMA },
      },
    },
    annotations: {
      title: "Audit GitHub Actions Workflows",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "maintguard_triage_issue",
    description:
      "Classify an open-source issue offline and read-only (no GitHub mutations): assigns classification (security-vulnerability, regression, bug-report, feature-request, performance, documentation, question, spam-or-invalid), priority (P0-P3), 0-100 reproductionScore, private security advisory flag, and a draft maintainer reply. Use this for issue intake and response drafting; use maintguard_scan_security instead if you only want raw prompt-injection/security findings on arbitrary text.",
    inputSchema: {
      type: "object",
      required: ["title", "body"],
      properties: {
        title: { type: "string", description: "Issue title text." },
        body: { type: "string", description: "Issue markdown body text." },
      },
    },
    outputSchema: {
      type: "object",
      required: [
        "classification",
        "priority",
        "reproductionScore",
        "reproductionStatus",
        "requiresPrivateSecurityAdvisory",
        "promptInjectionDetected",
        "suggestedLabels",
        "missingInformation",
        "draftMaintainerReply",
        "securityFindings",
      ],
      properties: {
        classification: {
          type: "string",
          enum: [
            "security-vulnerability",
            "bug-report",
            "regression",
            "feature-request",
            "performance",
            "documentation",
            "question",
            "spam-or-invalid",
          ],
        },
        priority: { type: "string", enum: ["P0", "P1", "P2", "P3"] },
        reproductionScore: { type: "number", description: "Bug reproduction completeness score from 0 to 100." },
        reproductionStatus: { type: "string", enum: ["complete", "partial", "missing", "not-applicable"] },
        requiresPrivateSecurityAdvisory: { type: "boolean" },
        promptInjectionDetected: { type: "boolean" },
        suggestedLabels: { type: "array", items: { type: "string" } },
        missingInformation: { type: "array", items: { type: "string" } },
        draftMaintainerReply: { type: "string" },
        securityFindings: { type: "array", items: SECURITY_FINDING_SCHEMA },
      },
    },
    annotations: {
      title: "Triage Open-Source Issue",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "maintguard_plan_release",
    description:
      "Compute the next SemVer version bump, detect undeclared breaking symbol changes, and draft Markdown release notes in a pure, read-only, offline computation (does not create git tags or releases). Use this for release cut planning across commits; use maintguard_review_diff instead for reviewing a single PR. When optional rangeDiffText is omitted, version bump relies solely on Conventional Commits without silent breaking-change cross-checking.",
    inputSchema: {
      type: "object",
      required: ["currentVersion", "commits"],
      properties: {
        currentVersion: { type: "string", description: "Current SemVer version (e.g. '0.2.0' or '1.4.2')." },
        commits: {
          type: "array",
          description: "Conventional commit entries since the previous release tag.",
          items: {
            type: "object",
            required: ["sha", "subject"],
            properties: {
              sha: { type: "string", description: "Git commit SHA." },
              subject: { type: "string", description: "Commit subject line (e.g. 'feat(mcp): add hints')." },
              body: { type: "string", description: "Optional commit body or BREAKING CHANGE footer." },
              author: { type: "string", description: "Optional commit author name or handle." },
            },
          },
        },
        rangeDiffText: {
          type: "string",
          description: "Optional unified git diff since previous tag; enables silent breaking-symbol cross-checking when provided.",
        },
        releaseDate: {
          type: "string",
          description: "Optional ISO release date (YYYY-MM-DD); defaults to current UTC date if omitted.",
        },
      },
    },
    outputSchema: {
      type: "object",
      required: [
        "currentVersion",
        "nextVersion",
        "bumpType",
        "bumpReasons",
        "silentBreakingWarnings",
        "stats",
        "commits",
        "changelogMarkdown",
      ],
      properties: {
        currentVersion: { type: "string" },
        nextVersion: { type: "string" },
        bumpType: { type: "string", enum: ["major", "minor", "patch"] },
        bumpReasons: { type: "array", items: { type: "string" } },
        silentBreakingWarnings: { type: "array", items: { type: "string" } },
        stats: { type: "object" },
        commits: { type: "array", items: { type: "object" } },
        changelogMarkdown: { type: "string" },
      },
    },
    annotations: {
      title: "Plan SemVer Release & Notes",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "maintguard_audit_governance",
    description:
      "Perform a read-only, offline 9-dimension OSS governance audit on a local repository directory, returning a 0-100 score, A+-D grade, per-check pass/remediation items (LICENSE, SECURITY.md, CONTRIBUTING.md, CODE_OF_CONDUCT.md, templates, CODEOWNERS, Dependabot/Renovate, lockfile, CI), and workflowFindings. Use this for full repository health evaluation; use maintguard_audit_workflows instead if you only want to audit GitHub Actions YAML files.",
    inputSchema: {
      type: "object",
      required: ["repoPath"],
      properties: {
        repoPath: { type: "string", description: "Path to local repository root directory (validated against symlink escape)." },
      },
    },
    outputSchema: {
      type: "object",
      required: ["repoPath", "score", "grade", "checks", "workflowFindings"],
      properties: {
        repoPath: { type: "string" },
        score: { type: "number", description: "Weighted governance score from 0 to 100." },
        grade: { type: "string", enum: ["A+", "A", "B", "C", "D"] },
        checks: { type: "array", items: { type: "object" } },
        workflowFindings: { type: "array", items: SECURITY_FINDING_SCHEMA },
      },
    },
    annotations: {
      title: "Audit Repository Governance & CI",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
];

export function handleMcpRequest(req: JsonRpcRequest): JsonRpcResponse | null {
  // Notifications without an `id` do not expect a JSON-RPC response
  if (req.id === undefined) {
    return null;
  }

  try {
    if (req.method === "initialize") {
      const clientProtocol =
        (req.params?.protocolVersion as string | undefined) ?? "2025-03-26";
      return {
        jsonrpc: "2.0",
        id: req.id,
        result: {
          protocolVersion: clientProtocol,
          capabilities: {
            tools: {},
          },
          serverInfo: {
            name: "maintguard",
            version: "0.2.1",
          },
        },
      };
    }

    if (req.method === "ping") {
      return { jsonrpc: "2.0", id: req.id, result: {} };
    }

    if (req.method === "tools/list") {
      return {
        jsonrpc: "2.0",
        id: req.id,
        result: {
          tools: MCP_TOOLS,
        },
      };
    }

    if (req.method === "tools/call") {
      const toolName = req.params?.name as string | undefined;
      const args = (req.params?.arguments ?? {}) as Record<string, unknown>;

      if (toolName === "maintguard_review_diff") {
        const report = analyzePullRequestDiff(String(args.diff ?? ""), {
          prTitle: args.prTitle ? String(args.prTitle) : undefined,
          prBody: args.prBody ? String(args.prBody) : undefined,
          codeownersContent: args.codeownersContent
            ? String(args.codeownersContent)
            : undefined,
        });
        const text =
          args.format === "markdown"
            ? formatPRReviewMarkdown(report)
            : JSON.stringify(report, null, 2);
        return {
          jsonrpc: "2.0",
          id: req.id,
          result: { content: [{ type: "text", text }], structuredContent: report },
        };
      }

      if (toolName === "maintguard_scan_security") {
        const findings = [];
        if (args.diff) {
          findings.push(...scanParsedDiff(parseUnifiedDiff(String(args.diff))));
        }
        if (args.untrustedText) {
          findings.push(
            ...scanUntrustedTextForPromptInjection(
              String(args.untrustedText),
              "UNTRUSTED_INPUT"
            )
          );
        }
        const output =
          args.format === "sarif"
            ? findingsToSarif(findings)
            : { count: findings.length, findings };
        return {
          jsonrpc: "2.0",
          id: req.id,
          result: {
            content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
            structuredContent: output,
          },
        };
      }

      if (toolName === "maintguard_audit_workflows") {
        const findings = [];
        if (args.workflowYaml) {
          findings.push(
            ...auditGitHubWorkflowContent(
              String(args.workflowYaml),
              String(args.filePath ?? ".github/workflows/inline.yml")
            )
          );
        } else if (args.repoPath) {
          for (const wf of readSafeWorkflowFiles(String(args.repoPath))) {
            findings.push(...auditGitHubWorkflowContent(wf.content, wf.relPath));
          }
        }
        const payload = { count: findings.length, findings };
        return {
          jsonrpc: "2.0",
          id: req.id,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify(payload, null, 2),
              },
            ],
            structuredContent: payload,
          },
        };
      }

      if (toolName === "maintguard_triage_issue") {
        const report = triageIssue({
          title: String(args.title ?? ""),
          body: String(args.body ?? ""),
        });
        return {
          jsonrpc: "2.0",
          id: req.id,
          result: {
            content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
            structuredContent: report,
          },
        };
      }

      if (toolName === "maintguard_plan_release") {
        const commits = Array.isArray(args.commits)
          ? (args.commits as RawCommitInput[])
          : [];
        const report = generateReleasePlan({
          currentVersion: String(args.currentVersion ?? "0.1.0"),
          commits,
          rangeDiffText: args.rangeDiffText ? String(args.rangeDiffText) : undefined,
          releaseDate: args.releaseDate ? String(args.releaseDate) : undefined,
        });
        return {
          jsonrpc: "2.0",
          id: req.id,
          result: {
            content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
            structuredContent: report,
          },
        };
      }

      if (toolName === "maintguard_audit_governance") {
        const report = auditRepositoryGovernance(String(args.repoPath ?? "."));
        return {
          jsonrpc: "2.0",
          id: req.id,
          result: {
            content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
            structuredContent: report,
          },
        };
      }

      return {
        jsonrpc: "2.0",
        id: req.id,
        error: {
          code: -32601,
          message: `Unknown MaintGuard MCP tool: ${String(toolName)}`,
        },
      };
    }

    return {
      jsonrpc: "2.0",
      id: req.id,
      error: {
        code: -32601,
        message: `Method not found: ${req.method}`,
      },
    };
  } catch (err) {
    return {
      jsonrpc: "2.0",
      id: req.id ?? null,
      error: {
        code: -32603,
        message: err instanceof Error ? err.message : String(err),
      },
    };
  }
}

export function startMcpStdioServer(): void {
  let buffer = Buffer.alloc(0);
  let useContentLengthFraming: boolean | null = null;

  const sendResponse = (res: JsonRpcResponse) => {
    const json = JSON.stringify(res);
    if (useContentLengthFraming) {
      const byteLen = Buffer.byteLength(json, "utf8");
      process.stdout.write(`Content-Length: ${byteLen}\r\n\r\n${json}`);
    } else {
      process.stdout.write(`${json}\n`);
    }
  };

  process.stdin.on("data", (chunk: Buffer) => {
    buffer = Buffer.concat([buffer, chunk]);

    while (buffer.length > 0) {
      if (useContentLengthFraming === null) {
        const preview = buffer.subarray(0, 32).toString("utf8").trimStart();
        if (!preview) break;
        useContentLengthFraming = /^Content-Length:/i.test(preview);
      }

      if (useContentLengthFraming) {
        const headerEnd = buffer.indexOf("\r\n\r\n");
        if (headerEnd === -1) break;
        const headerStr = buffer.subarray(0, headerEnd).toString("utf8");
        const lenMatch = headerStr.match(/Content-Length:\s*(\d+)/i);
        if (!lenMatch || !lenMatch[1]) {
          buffer = Buffer.alloc(0);
          break;
        }
        const contentLength = Number.parseInt(lenMatch[1], 10);
        const totalFrameLength = headerEnd + 4 + contentLength;
        if (buffer.length < totalFrameLength) break;

        const bodyStr = buffer
          .subarray(headerEnd + 4, totalFrameLength)
          .toString("utf8");
        buffer = buffer.subarray(totalFrameLength);

        try {
          const req = JSON.parse(bodyStr) as JsonRpcRequest;
          const res = handleMcpRequest(req);
          if (res) sendResponse(res);
        } catch {
          sendResponse({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Parse error" },
          });
        }
      } else {
        const newlineIdx = buffer.indexOf("\n");
        if (newlineIdx === -1) break;
        const lineStr = buffer.subarray(0, newlineIdx).toString("utf8").trim();
        buffer = buffer.subarray(newlineIdx + 1);
        if (!lineStr) continue;

        try {
          const req = JSON.parse(lineStr) as JsonRpcRequest;
          const res = handleMcpRequest(req);
          if (res) sendResponse(res);
        } catch {
          sendResponse({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Parse error" },
          });
        }
      }
    }
  });
}
