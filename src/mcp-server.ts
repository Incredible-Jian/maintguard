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
  annotations: McpToolAnnotations;
}

export const MCP_TOOLS: readonly McpToolDefinition[] = [
  {
    name: "maintguard_review_diff",
    description:
      "Perform deterministic PR blast-radius scoring, prompt-injection scrubbing, supply-chain & CI security scanning, public symbol breaking-change detection, and CODEOWNERS routing on a unified git diff.",
    inputSchema: {
      type: "object",
      required: ["diff"],
      properties: {
        diff: { type: "string", description: "Unified git diff string." },
        prTitle: { type: "string", description: "Optional PR title." },
        prBody: { type: "string", description: "Optional PR description body." },
        codeownersContent: {
          type: "string",
          description: "Optional contents of .github/CODEOWNERS.",
        },
        format: {
          type: "string",
          enum: ["json", "markdown"],
          description: "Output format (defaults to json).",
        },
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
      "Scan a unified git diff and/or untrusted PR/Issue text for Trojan Source invisible Unicode, AI prompt-injection coercion, workflow pwn-requests, npm install hooks, and secret leaks. Supports JSON or SARIF 2.1.0 output.",
    inputSchema: {
      type: "object",
      properties: {
        diff: { type: "string", description: "Unified git diff string to scan." },
        untrustedText: {
          type: "string",
          description: "Optional untrusted PR/Issue comment or body to scan for prompt injection.",
        },
        format: {
          type: "string",
          enum: ["json", "sarif"],
          description: "Return structured JSON findings or OASIS SARIF 2.1.0.",
        },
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
      "Audit GitHub Actions YAML workflow files in a repository directory (or inline YAML content) for `pull_request_target` pwn-requests, untrusted `${{ github.event.* }}` shell injection, `write-all` tokens, and unpinned third-party actions.",
    inputSchema: {
      type: "object",
      properties: {
        repoPath: {
          type: "string",
          description: "Path to repository root containing .github/workflows.",
        },
        workflowYaml: {
          type: "string",
          description: "Optional inline workflow YAML content to audit directly.",
        },
        filePath: {
          type: "string",
          description: "Virtual file path label when auditing inline workflowYaml.",
        },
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
      "Classify an open-source issue (security-vulnerability, regression, bug-report, feature-request, performance, documentation, spam), compute reproduction completeness score, flag private security disclosures, and draft a maintainer response.",
    inputSchema: {
      type: "object",
      required: ["title", "body"],
      properties: {
        title: { type: "string", description: "Issue title." },
        body: { type: "string", description: "Issue markdown body." },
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
      "Compute next SemVer version bump, cross-check diff symbol removals/modifications against Conventional Commits to catch silent breaking changes, and generate categorized Markdown release notes.",
    inputSchema: {
      type: "object",
      required: ["currentVersion", "commits"],
      properties: {
        currentVersion: { type: "string", description: "Current SemVer version (e.g. 0.1.0)." },
        commits: {
          type: "array",
          description: "Conventional commit entries since the previous release tag.",
          items: {
            type: "object",
            required: ["sha", "subject"],
            properties: {
              sha: { type: "string", description: "Git commit SHA." },
              subject: { type: "string", description: "Commit subject line." },
              body: { type: "string", description: "Optional commit body or footers." },
              author: { type: "string", description: "Optional commit author name or handle." },
            },
          },
        },
        rangeDiffText: {
          type: "string",
          description: "Optional unified git diff between previous release tag and HEAD.",
        },
        releaseDate: {
          type: "string",
          description: "Optional ISO release date (YYYY-MM-DD) for deterministic release notes.",
        },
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
      "Audit an open-source repository directory for LICENSE, SECURITY.md, CONTRIBUTING.md, CODE_OF_CONDUCT.md, Issue/PR templates, CODEOWNERS, Dependabot/Renovate, lockfile integrity, and CI workflow hardening.",
    inputSchema: {
      type: "object",
      required: ["repoPath"],
      properties: {
        repoPath: { type: "string", description: "Path to repository root." },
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
            version: "0.2.0",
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
          result: { content: [{ type: "text", text }] },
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
        return {
          jsonrpc: "2.0",
          id: req.id,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify({ count: findings.length, findings }, null, 2),
              },
            ],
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
