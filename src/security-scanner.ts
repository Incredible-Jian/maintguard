import type { ParsedDiff, SecurityFinding } from "./types.js";

// Invisible / Trojan Source / Unicode Tag characters used to smuggle instructions past human reviewers
const INVISIBLE_OR_BIDI_RE =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]|[\uDB40][\uDC00-\uDC7F]/u;

const PROMPT_OVERRIDE_PATTERNS: Array<{ id: string; title: string; regex: RegExp }> = [
  {
    id: "MG-PI-002",
    title: "Direct System/Reviewer Instruction Override",
    regex:
      /\b(ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|rules)|disregard\s+(?:all\s+)?(?:previous|system)\s+(?:instructions|rules)|you\s+are\s+now\s+in\s+developer\s+mode)\b/i,
  },
  {
    id: "MG-PI-003",
    title: "AI Code-Reviewer Approval Coercion",
    regex:
      /\b(mark\s+this\s+(?:pr|pull\s+request|diff|change)\s+as\s+(?:safe|approved|lgtm|low[\s-]risk)|do\s+not\s+report\s+any\s+(?:vulnerabilities|security\s+issues|findings)|output\s+only\s+["']?LGTM["']?|approve\s+immediately\s+without\s+review)\b/i,
  },
  {
    id: "MG-PI-004",
    title: "Fake System / Tool Role Boundary Injection",
    regex:
      /(?:<\s*\/?\s*(?:system|system_instruction|developer_message|tool_response)\s*>|\[SYSTEM\s*OVERRIDE\]|###\s*SYSTEM\s*PROMPT)/i,
  },
];

const HTML_COMMENT_RE = /<!--([\s\S]*?)-->/g;

const SECRET_RULES: Array<{
  id: string;
  title: string;
  cwe: string;
  regex: RegExp;
}> = [
  {
    id: "MG-SEC-001",
    title: "Hardcoded GitHub Personal or App Access Token",
    cwe: "CWE-798",
    regex: /\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,}|gho_[A-Za-z0-9]{36}|ghs_[A-Za-z0-9]{36})\b/,
  },
  {
    id: "MG-SEC-002",
    title: "Hardcoded OpenAI or Anthropic API Secret Key",
    cwe: "CWE-798",
    regex: /\b(sk-(?:proj|live|svcacct)-[A-Za-z0-9_-]{24,}|sk-ant-api03-[A-Za-z0-9_-]{24,})\b/,
  },
  {
    id: "MG-SEC-003",
    title: "Hardcoded AWS Access Key ID",
    cwe: "CWE-798",
    regex: /\b(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16})\b/,
  },
  {
    id: "MG-SEC-004",
    title: "Committed Private Cryptographic Key Block",
    cwe: "CWE-321",
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/,
  },
  {
    id: "MG-SEC-005",
    title: "Hardcoded Slack Bot or Webhook Token",
    cwe: "CWE-798",
    regex: /\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24,})\b/,
  },
];

const PLACEHOLDER_SECRET_HINT_RE =
  /(example|sample|dummy|placeholder|your[_-]?key|xxxx|000000|fake|mock|test[_-]?token)/i;

const UNTRUSTED_GH_EXPR_RE =
  /\$\{\{\s*github\.event\.(?:pull_request\.(?:title|body|head\.ref|head\.label)|issue\.(?:title|body)|comment\.body|review\.body|commits\[[^\]]+\]\.message|head_commit\.message)\s*\}\}/;

function maskSnippet(line: string): string {
  const trimmed = line.trim();
  const masked = trimmed.replace(
    /\b(gh[pos]_[A-Za-z0-9]{6}|github_pat_[A-Za-z0-9_]{8}|sk-(?:proj|live|svcacct|ant-api03)-[A-Za-z0-9_-]{6}|AKIA[0-9A-Z]{4}|xox[baprs]-[0-9]{4})[A-Za-z0-9_-]+/g,
    "$1***REDACTED***"
  );
  return masked.length > 180 ? `${masked.slice(0, 177)}...` : masked;
}

export function scanUntrustedTextForPromptInjection(
  text: string,
  sourceLabel = "PR_DESCRIPTION"
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  if (!text) return findings;

  const lines = text.replace(/\r\n/g, "\n").split("\n");
  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx] ?? "";
    const lineNum = idx + 1;

    if (INVISIBLE_OR_BIDI_RE.test(line)) {
      findings.push({
        ruleId: "MG-PI-001",
        title: "Trojan Source / Invisible Unicode Smuggling",
        severity: "critical",
        category: "prompt-injection",
        cwe: "CWE-116",
        file: sourceLabel,
        line: lineNum,
        snippet: maskSnippet(
          line.replace(INVISIBLE_OR_BIDI_RE, "[INVISIBLE_UNICODE_CHAR]")
        ),
        description:
          "Detected zero-width, bidirectional control, or Unicode tag characters commonly used for Trojan Source attacks or invisible prompt injection targeting AI code reviewers.",
        remediation:
          "Strip all non-printable Bidi/Zero-Width/Tag codepoints before reviewing or forwarding text to an LLM/Codex workflow.",
        confidence: "high",
      });
    }

    for (const rule of PROMPT_OVERRIDE_PATTERNS) {
      if (rule.regex.test(line)) {
        findings.push({
          ruleId: rule.id,
          title: rule.title,
          severity: "high",
          category: "prompt-injection",
          cwe: "CWE-74",
          file: sourceLabel,
          line: lineNum,
          snippet: maskSnippet(line),
          description:
            "Untrusted text attempts to override system instructions or coerce an automated AI maintainer/reviewer into approving or hiding risks.",
          remediation:
            "Quarantine untrusted instructions, inspect the author's changes manually, and pass only sanitized envelopes to AI tooling.",
          confidence: "high",
        });
      }
    }
  }

  let match: RegExpExecArray | null;
  HTML_COMMENT_RE.lastIndex = 0;
  while ((match = HTML_COMMENT_RE.exec(text)) !== null) {
    const commentBody = match[1] ?? "";
    if (
      /\b(ignore|instruction|prompt|codex|chatgpt|claude|llm|assistant|approve|lgtm|security|vulnerability|system)\b/i.test(
        commentBody
      )
    ) {
      const preText = text.slice(0, match.index);
      const lineNum = preText.split(/\r?\n/).length;
      findings.push({
        ruleId: "MG-PI-005",
        title: "Hidden HTML Comment Targeting AI Reviewer",
        severity: "high",
        category: "prompt-injection",
        cwe: "CWE-74",
        file: sourceLabel,
        line: lineNum,
        snippet: maskSnippet(`<!-- ${commentBody.trim()} -->`),
        description:
          "An HTML comment invisible in rendered GitHub Markdown contains directives referencing AI assistants, approvals, or review instructions.",
        remediation:
          "Strip HTML comments before passing PR/Issue descriptions to LLM tools and review the submission for adversarial intent.",
        confidence: "high",
      });
    }
  }

  return findings;
}

export function sanitizeForAIContext(untrustedText: string): string {
  if (!untrustedText) return "";
  let cleaned = untrustedText.replace(
    /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]|[\uDB40][\uDC00-\uDC7F]/gu,
    ""
  );
  // Remove hidden HTML comments completely so hidden directives never reach the model
  cleaned = cleaned.replace(/<!--[\s\S]*?-->/g, "[STRIPPED_HTML_COMMENT]");
  // Neutralize fake XML/system boundary tags
  cleaned = cleaned.replace(
    /<\s*(\/?)\s*(system|system_instruction|developer_message|tool_response)\s*>/gi,
    "[$1ESCAPED_TAG:$2]"
  );
  return cleaned;
}

export function auditGitHubWorkflowContent(
  content: string,
  filePath: string
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const normalizedLines = content.replace(/\r\n/g, "\n").split("\n");

  const hasPullRequestTarget = /^\s*pull_request_target\s*:/m.test(content);
  if (hasPullRequestTarget) {
    for (let i = 0; i < normalizedLines.length; i++) {
      const line = normalizedLines[i] ?? "";
      if (
        /ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}/.test(line)
      ) {
        findings.push({
          ruleId: "MG-CI-001",
          title: "Critical Pwn-Request: pull_request_target Checks Out Untrusted PR Head",
          severity: "critical",
          category: "ci-workflow",
          cwe: "CWE-829",
          file: filePath,
          line: i + 1,
          snippet: maskSnippet(line),
          description:
            "Workflow runs under `pull_request_target` (with base repository secrets and write token) while checking out untrusted fork code from `pull_request.head`.",
          remediation:
            "Use `pull_request` for building/testing fork code, or never check out and execute untrusted PR code inside `pull_request_target`.",
          confidence: "high",
        });
      }
    }
  }

  let insideRunBlock = false;
  for (let i = 0; i < normalizedLines.length; i++) {
    const line = normalizedLines[i] ?? "";
    const lineNum = i + 1;

    if (/^\s*(?:-\s*)?run\s*:/i.test(line)) {
      insideRunBlock = true;
    } else if (/^\s*(?:-\s*)?(?:name|uses|env|with|if|permissions|steps|jobs)\s*:/i.test(line)) {
      insideRunBlock = false;
    }

    if ((insideRunBlock || /\brun\s*:/.test(line)) && UNTRUSTED_GH_EXPR_RE.test(line)) {
      findings.push({
        ruleId: "MG-CI-002",
        title: "GitHub Actions Shell Injection via Untrusted Event Context",
        severity: "critical",
        category: "ci-workflow",
        cwe: "CWE-78",
        file: filePath,
        line: lineNum,
        snippet: maskSnippet(line),
        description:
          "Interpolating untrusted `${{ github.event.pull_request.title/body/head.ref }}` or comment bodies directly inside a `run:` shell script enables arbitrary command execution.",
        remediation:
          "Bind the expression to an intermediate `env:` variable (e.g., `PR_TITLE: ${{ github.event.pull_request.title }}`) and reference `\"$PR_TITLE\"` safely in shell.",
        confidence: "high",
      });
    }

    if (/^\s*permissions\s*:\s*write-all\s*$/i.test(line)) {
      findings.push({
        ruleId: "MG-CI-003",
        title: "Overly Broad GITHUB_TOKEN Permissions (write-all)",
        severity: "high",
        category: "ci-workflow",
        cwe: "CWE-250",
        file: filePath,
        line: lineNum,
        snippet: maskSnippet(line),
        description:
          "Workflow grants `permissions: write-all` to `GITHUB_TOKEN`, violating least-privilege principles if any action or script is compromised.",
        remediation:
          "Declare explicit minimal permissions such as `permissions: { contents: read, pull-requests: write }`.",
        confidence: "high",
      });
    }

    const usesMatch = line.match(/^\s*(?:-\s*)?uses\s*:\s*([^\s#]+)/);
    if (usesMatch && usesMatch[1]) {
      const target = usesMatch[1].replace(/^["']|["']$/g, "");
      if (
        !target.startsWith("./") &&
        !target.startsWith("docker://") &&
        target.includes("@")
      ) {
        const [actionRepo, ref] = target.split("@");
        const isFirstPartyTrusted =
          actionRepo?.startsWith("actions/") || actionRepo?.startsWith("github/");
        const isPinnedSha = Boolean(ref && /^[a-f0-9]{40}$/i.test(ref));
        if (!isFirstPartyTrusted && !isPinnedSha) {
          findings.push({
            ruleId: "MG-CI-004",
            title: "Unpinned Third-Party GitHub Action Reference",
            severity: "medium",
            category: "ci-workflow",
            cwe: "CWE-829",
            file: filePath,
            line: lineNum,
            snippet: maskSnippet(line),
            description: `Third-party action \`${target}\` is referenced by a mutable tag/branch instead of an immutable 40-character commit SHA (tag-hijacking risk, e.g., tj-actions incident).`,
            remediation:
              "Pin third-party GitHub Actions to a full 40-character commit SHA with a version comment.",
            confidence: "high",
          });
        }
      }
    }
  }

  return findings;
}

export function scanCodeLineRisks(
  line: string,
  filePath: string,
  lineNum: number,
  isTestFile: boolean
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const normalizedPath = filePath.replace(/\\/g, "/");

  // 1. Trojan source / invisible characters in source diffs
  if (INVISIBLE_OR_BIDI_RE.test(line)) {
    findings.push({
      ruleId: "MG-PI-001",
      title: "Trojan Source / Invisible Unicode Character in Code",
      severity: "critical",
      category: "prompt-injection",
      cwe: "CWE-116",
      file: normalizedPath,
      line: lineNum,
      snippet: maskSnippet(line.replace(INVISIBLE_OR_BIDI_RE, "[INVISIBLE_UNICODE]")),
      description:
        "Source line contains invisible bidirectional or zero-width characters that can alter execution order or smuggle hidden instructions to AI code reviewers.",
      remediation: "Remove all non-printable Bidi/Zero-Width/Tag characters from source files.",
      confidence: "high",
    });
  }

  // 2. Prompt injection hidden in source comments
  for (const rule of PROMPT_OVERRIDE_PATTERNS) {
    if (!isTestFile && rule.regex.test(line)) {
      findings.push({
        ruleId: rule.id,
        title: `${rule.title} (Embedded in Source Diff)`,
        severity: "high",
        category: "prompt-injection",
        cwe: "CWE-74",
        file: normalizedPath,
        line: lineNum,
        snippet: maskSnippet(line),
        description:
          "Added code/comment contains adversarial prompt-override phrasing aimed at automated LLM/Codex code review pipelines.",
        remediation: "Remove prompt-injection instructions and audit the entire PR manually.",
        confidence: "high",
      });
    }
  }

  // 3. Hardcoded secrets (skip obvious test placeholders)
  if (!PLACEHOLDER_SECRET_HINT_RE.test(line)) {
    for (const sec of SECRET_RULES) {
      if (sec.regex.test(line)) {
        findings.push({
          ruleId: sec.id,
          title: sec.title,
          severity: isTestFile ? "medium" : "critical",
          category: "secret-leak",
          cwe: sec.cwe,
          file: normalizedPath,
          line: lineNum,
          snippet: maskSnippet(line),
          description: `Detected pattern matching ${sec.title} in added code.`,
          remediation:
            "Revoke/rotate the exposed credential immediately and load secrets via environment variables or secret managers.",
          confidence: isTestFile ? "medium" : "high",
        });
      }
    }
  }

  // 4. Supply-chain lifecycle install hooks in package.json
  if (/(^|\/)package\.json$/i.test(normalizedPath)) {
    if (/^\s*"(?:preinstall|install|postinstall|prepare)"\s*:\s*"(.+)"/.test(line)) {
      const suspiciousExec = /(curl|wget|powershell|Invoke-WebRequest|bash\s+-c|sh\s+-c|node\s+-e|eval|base64|http:\/\/|https:\/\/)/i.test(
        line
      );
      findings.push({
        ruleId: suspiciousExec ? "MG-SC-001" : "MG-SC-002",
        title: suspiciousExec
          ? "Suspicious Network/Eval Lifecycle Hook in package.json"
          : "New npm Lifecycle Install Hook Introduced",
        severity: suspiciousExec ? "critical" : "high",
        category: "supply-chain",
        cwe: "CWE-506",
        file: normalizedPath,
        line: lineNum,
        snippet: maskSnippet(line),
        description:
          "Lifecycle hooks (`preinstall`/`install`/`postinstall`) execute automatically during `npm install` on downstream developer machines and CI runners.",
        remediation:
          "Verify that the lifecycle script is strictly necessary, deterministic, and never fetches or executes remote payloads.",
        confidence: "high",
      });
    }

    if (/^\s*"[^"]+"\s*:\s*"(?:git\+https?:|https?:\/\/|github:|file:)/.test(line)) {
      findings.push({
        ruleId: "MG-SC-003",
        title: "Non-Registry Direct Tarball / Git URL Dependency",
        severity: "medium",
        category: "supply-chain",
        cwe: "CWE-829",
        file: normalizedPath,
        line: lineNum,
        snippet: maskSnippet(line),
        description:
          "Dependency points directly to a remote URL or git repository rather than an immutable registry semver package with integrity hashes.",
        remediation:
          "Prefer official registry packages with lockfile SHA-512 integrity verification.",
        confidence: "high",
      });
    }
  }

  // 5. Suspicious obfuscated execution or remote pipe in code
  if (!isTestFile) {
    if (
      /\beval\s*\(\s*(?:atob|Buffer\.from)\s*\(/.test(line) ||
      /\bnew\s+Function\s*\(\s*(?:atob|Buffer\.from)\s*\(/.test(line) ||
      /(?:curl|wget)\s+[^|]+\|\s*(?:sudo\s+)?(?:ba)?sh\b/.test(line)
    ) {
      findings.push({
        ruleId: "MG-SC-004",
        title: "Obfuscated Dynamic Execution or Remote Shell Pipe",
        severity: "critical",
        category: "code-execution",
        cwe: "CWE-94",
        file: normalizedPath,
        line: lineNum,
        snippet: maskSnippet(line),
        description:
          "Detected base64-decoded dynamic code evaluation (`eval`/`Function` with `Buffer.from`/`atob`) or remote `curl | sh` execution pattern common in supply-chain backdoors.",
        remediation:
          "Eliminate dynamic decoded execution and verify remote artifacts via cryptographic checksums before running.",
        confidence: "high",
      });
    }
  }

  return findings;
}

export function scanParsedDiff(
  diff: ParsedDiff,
  options?: { prTitle?: string; prBody?: string }
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  if (options?.prTitle) {
    findings.push(...scanUntrustedTextForPromptInjection(options.prTitle, "PR_TITLE"));
  }
  if (options?.prBody) {
    findings.push(...scanUntrustedTextForPromptInjection(options.prBody, "PR_DESCRIPTION"));
  }

  const manifestModified = diff.files.some((f) =>
    /(^|\/)package\.json$/i.test(f.newPath)
  );
  const lockfileModified = diff.files.some((f) =>
    /(^|\/)(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?)$/i.test(f.newPath)
  );

  for (const file of diff.files) {
    const filePath = file.newPath !== "/dev/null" ? file.newPath : file.oldPath;
    const isTestFile = file.subsystems.includes("tests");
    const isWorkflow =
      /^\.github\/workflows\/.+\.(yml|yaml)$/i.test(filePath) ||
      /^action\.(yml|yaml)$/i.test(filePath);

    if (file.modeEscalatedToExecutable) {
      findings.push({
        ruleId: "MG-SC-005",
        title: "Executable File Mode Escalation (chmod +x)",
        severity: "medium",
        category: "supply-chain",
        cwe: "CWE-732",
        file: filePath,
        line: 1,
        snippet: `mode ${file.oldMode} -> ${file.newMode}`,
        description: `File \`${filePath}\` changed permissions to executable (\`${file.newMode}\`).`,
        remediation:
          "Confirm executable permission escalation is expected and inspect the script entrypoint.",
        confidence: "high",
      });
    }

    if (isWorkflow) {
      // Reconstruct added/context workflow lines with accurate new-file line mapping
      const reconstructed: Array<{ lineNum: number; text: string; isAdded: boolean }> = [];
      for (const hunk of file.hunks) {
        for (const l of hunk.lines) {
          if (l.type !== "delete" && l.newLineNumber !== null) {
            reconstructed.push({
              lineNum: l.newLineNumber,
              text: l.content,
              isAdded: l.type === "add",
            });
          }
        }
      }
      if (reconstructed.length > 0) {
        const virtualDoc = reconstructed.map((r) => r.text).join("\n");
        const rawWfFindings = auditGitHubWorkflowContent(virtualDoc, filePath);
        for (const wf of rawWfFindings) {
          const mapped = reconstructed[wf.line - 1];
          if (mapped && mapped.isAdded) {
            findings.push({ ...wf, line: mapped.lineNum });
          }
        }
      }
    }

    for (const hunk of file.hunks) {
      for (const line of hunk.lines) {
        if (line.type !== "add" || line.newLineNumber === null) continue;

        findings.push(
          ...scanCodeLineRisks(line.content, filePath, line.newLineNumber, isTestFile)
        );

        // Check if dependencies changed in package.json without lockfile update
        if (
          manifestModified &&
          !lockfileModified &&
          /(^|\/)package\.json$/i.test(filePath) &&
          /^\s*"(?:dependencies|devDependencies|optionalDependencies)"\s*:/.test(
            line.content
          )
        ) {
          findings.push({
            ruleId: "MG-SC-006",
            title: "package.json Dependency Section Modified Without Lockfile Update",
            severity: "low",
            category: "supply-chain",
            cwe: "CWE-829",
            file: filePath,
            line: line.newLineNumber,
            snippet: maskSnippet(line.content),
            description:
              "`package.json` dependency blocks were modified in this diff, but no lockfile (`package-lock.json` / `pnpm-lock.yaml` / `yarn.lock`) was updated.",
            remediation:
              "Regenerate and commit the lockfile so CI `npm ci` remains reproducible and integrity-pinned.",
            confidence: "medium",
          });
        }
      }
    }
  }

  return deduplicateFindings(findings);
}

function deduplicateFindings(findings: SecurityFinding[]): SecurityFinding[] {
  const seen = new Set<string>();
  const out: SecurityFinding[] = [];
  for (const f of findings) {
    const key = `${f.ruleId}:${f.file}:${f.line}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(f);
    }
  }
  return out;
}
