import type {
  DiffHunk,
  ParsedDiff,
  ParsedFileDiff,
  SubsystemTag,
  SymbolChange,
} from "./types.js";

const HUNK_HEADER_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?:\s?(.*))?$/;

interface ExtractedSymbol {
  symbol: string;
  kind: SymbolChange["kind"];
  signature: string;
  line: number;
}

const EXPORT_PATTERNS: Array<{ kind: SymbolChange["kind"]; regex: RegExp }> = [
  {
    kind: "function",
    regex:
      /^\s*export\s+(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*(\([^)]*\)(?:\s*:\s*[^\{;]+)?)/,
  },
  {
    kind: "class",
    regex: /^\s*export\s+(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)(?:\s+[^{]+)?/,
  },
  {
    kind: "interface",
    regex: /^\s*export\s+interface\s+([A-Za-z_$][\w$]*)(?:<[^>]+>)?/,
  },
  {
    kind: "type",
    regex: /^\s*export\s+type\s+([A-Za-z_$][\w$]*)(?:<[^>]+>)?\s*=\s*(.+)/,
  },
  {
    kind: "const",
    regex: /^\s*export\s+(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*([^=]+))?=/,
  },
  {
    kind: "function",
    regex: /^\s*def\s+([a-zA-Z_][\w]*)\s*(\([^)]*\)(?:\s*->\s*[^:]+)?)\s*:/,
  },
  {
    kind: "function",
    regex: /^\s*func\s+([A-Z][\w]*)\s*(\([^)]*\)(?:\s*[^{]+)?)/,
  },
  {
    kind: "function",
    regex: /^\s*pub\s+(?:async\s+)?fn\s+([a-zA-Z_][\w]*)\s*(?:<[^>]+>)?(\([^)]*\)(?:\s*->\s*[^{;]+)?)/,
  },
];

function extractExportedSymbol(content: string, line: number): ExtractedSymbol | null {
  for (const { kind, regex } of EXPORT_PATTERNS) {
    const match = content.match(regex);
    if (match && match[1]) {
      // Python private helpers starting with `_` are non-public
      if (content.trimStart().startsWith("def _")) {
        continue;
      }
      return {
        symbol: match[1],
        kind,
        signature: content.trim().replace(/\s*\{\s*$/, ""),
        line,
      };
    }
  }
  return null;
}

export function classifyFileSubsystems(filePath: string): SubsystemTag[] {
  const normalized = filePath.replace(/\\/g, "/").toLowerCase();
  const tags = new Set<SubsystemTag>();

  if (
    normalized.startsWith(".github/workflows/") ||
    normalized.startsWith(".github/actions/") ||
    normalized === "action.yml" ||
    normalized === "action.yaml" ||
    normalized.includes(".gitlab-ci") ||
    normalized.includes(" Jenkinsfile".toLowerCase()) ||
    normalized.endsWith("dockerfile")
  ) {
    tags.add("ci-cd");
  }

  if (
    /(^|\/)(package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|pyproject\.toml|requirements.*\.txt|poetry\.lock|uv\.lock|cargo\.toml|cargo\.lock|go\.mod|go\.sum|gemfile(\.lock)?)$/.test(
      normalized
    )
  ) {
    tags.add("dependencies");
  }

  if (
    /(auth|oauth|jwt|token|crypto|secret|permission|rbac|acl|security|sanitiz|firewall|cert|tls|password)/i.test(
      normalized
    )
  ) {
    tags.add("security-auth");
  }

  if (
    /(^|\/)(test|tests|__tests__|spec|specs)\//.test(normalized) ||
    /\.(test|spec)\.[a-z0-9]+$/.test(normalized) ||
    /_test\.go$/.test(normalized)
  ) {
    tags.add("tests");
  }

  if (
    /\.(md|mdx|rst|txt)$/.test(normalized) &&
    !normalized.endsWith("requirements.txt") &&
    !normalized.includes("security.md")
  ) {
    tags.add("docs");
  }

  if (/(migration|schema|\.sql$|prisma\/|drizzle\/)/i.test(normalized)) {
    tags.add("database-schema");
  }

  if (
    /(^|\/)(index|public|api|exports|sdk|client)\.(ts|tsx|js|mjs|py|go|rs)$/.test(normalized) ||
    normalized.startsWith("src/api/") ||
    normalized.startsWith("include/")
  ) {
    tags.add("public-api");
  }

  if (
    /(tsconfig.*\.json|eslint|prettier|\.editorconfig|vite\.config|webpack\.config|\.env\.example)/.test(
      normalized
    )
  ) {
    tags.add("config");
  }

  if (tags.size === 0) {
    tags.add("core-logic");
  }

  return [...tags];
}

function stripDiffPrefix(rawPath: string): string {
  const trimmed = rawPath.trim().replace(/^"|"$/g, "");
  if (trimmed === "/dev/null") {
    return "/dev/null";
  }
  return trimmed.replace(/^[ab]\//, "");
}

function analyzeFileSymbolChanges(file: ParsedFileDiff): SymbolChange[] {
  if (file.subsystems.includes("tests") || file.subsystems.includes("docs")) {
    return [];
  }

  const removedMap = new Map<string, ExtractedSymbol>();
  const addedMap = new Map<string, ExtractedSymbol>();

  for (const hunk of file.hunks) {
    for (const line of hunk.lines) {
      if (line.type === "delete") {
        const sym = extractExportedSymbol(line.content, line.oldLineNumber ?? hunk.oldStart);
        if (sym) {
          removedMap.set(sym.symbol, sym);
        }
      } else if (line.type === "add") {
        const sym = extractExportedSymbol(line.content, line.newLineNumber ?? hunk.newStart);
        if (sym) {
          addedMap.set(sym.symbol, sym);
        }
      }
    }
  }

  const changes: SymbolChange[] = [];

  for (const [symbol, oldSym] of removedMap.entries()) {
    const newSym = addedMap.get(symbol);
    if (!newSym) {
      changes.push({
        symbol,
        kind: oldSym.kind,
        changeType: "removed",
        file: file.oldPath !== "/dev/null" ? file.oldPath : file.newPath,
        line: oldSym.line,
        signatureBefore: oldSym.signature,
        potentiallyBreaking: true,
      });
    } else if (oldSym.signature !== newSym.signature) {
      changes.push({
        symbol,
        kind: newSym.kind,
        changeType: "modified",
        file: file.newPath,
        line: newSym.line,
        signatureBefore: oldSym.signature,
        signatureAfter: newSym.signature,
        potentiallyBreaking: true,
      });
    }
  }

  for (const [symbol, newSym] of addedMap.entries()) {
    if (!removedMap.has(symbol)) {
      changes.push({
        symbol,
        kind: newSym.kind,
        changeType: "added",
        file: file.newPath,
        line: newSym.line,
        signatureAfter: newSym.signature,
        potentiallyBreaking: false,
      });
    }
  }

  return changes;
}

export function parseUnifiedDiff(diffText: string): ParsedDiff {
  const lines = diffText.replace(/\r\n/g, "\n").split("\n");
  const files: ParsedFileDiff[] = [];

  let currentFile: ParsedFileDiff | null = null;
  let currentHunk: DiffHunk | null = null;
  let oldCursor = 0;
  let newCursor = 0;

  const finalizeFile = () => {
    if (!currentFile) return;
    const effectivePath =
      currentFile.newPath !== "/dev/null" ? currentFile.newPath : currentFile.oldPath;
    currentFile.subsystems = classifyFileSubsystems(effectivePath);
    currentFile.modeEscalatedToExecutable = Boolean(
      currentFile.newMode?.endsWith("755") &&
        currentFile.oldMode &&
        !currentFile.oldMode.endsWith("755")
    );
    currentFile.symbolChanges = analyzeFileSymbolChanges(currentFile);
    if (currentFile.symbolChanges.some((s) => s.potentiallyBreaking)) {
      if (!currentFile.subsystems.includes("public-api")) {
        currentFile.subsystems.push("public-api");
      }
    }
    files.push(currentFile);
    currentFile = null;
    currentHunk = null;
  };

  for (const rawLine of lines) {
    if (rawLine.startsWith("diff --git ")) {
      finalizeFile();
      const headerMatch = rawLine.match(/^diff --git a\/(.+?) b\/(.+)$/);
      const oldPath = headerMatch?.[1] ?? "";
      const newPath = headerMatch?.[2] ?? "";
      currentFile = {
        oldPath,
        newPath,
        status: "modified",
        isBinary: false,
        modeEscalatedToExecutable: false,
        additions: 0,
        deletions: 0,
        subsystems: [],
        hunks: [],
        symbolChanges: [],
      };
      continue;
    }

    if (!currentFile) {
      // Support plain unified diffs without `diff --git` prefix
      if (rawLine.startsWith("--- ")) {
        currentFile = {
          oldPath: stripDiffPrefix(rawLine.slice(4)),
          newPath: "",
          status: "modified",
          isBinary: false,
          modeEscalatedToExecutable: false,
          additions: 0,
          deletions: 0,
          subsystems: [],
          hunks: [],
          symbolChanges: [],
        };
      }
      continue;
    }

    if (!currentHunk) {
      if (rawLine.startsWith("new file mode ")) {
        currentFile.status = "added";
        currentFile.newMode = rawLine.slice("new file mode ".length).trim();
        continue;
      }
      if (rawLine.startsWith("deleted file mode ")) {
        currentFile.status = "deleted";
        currentFile.oldMode = rawLine.slice("deleted file mode ".length).trim();
        continue;
      }
      if (rawLine.startsWith("old mode ")) {
        currentFile.oldMode = rawLine.slice("old mode ".length).trim();
        continue;
      }
      if (rawLine.startsWith("new mode ")) {
        currentFile.newMode = rawLine.slice("new mode ".length).trim();
        continue;
      }
      if (rawLine.startsWith("rename from ")) {
        currentFile.status = "renamed";
        currentFile.oldPath = rawLine.slice("rename from ".length).trim();
        continue;
      }
      if (rawLine.startsWith("rename to ")) {
        currentFile.status = "renamed";
        currentFile.newPath = rawLine.slice("rename to ".length).trim();
        continue;
      }
      if (rawLine.startsWith("Binary files ") || rawLine === "GIT binary patch") {
        currentFile.isBinary = true;
        continue;
      }
      if (rawLine.startsWith("--- ")) {
        const parsed = stripDiffPrefix(rawLine.slice(4));
        if (parsed === "/dev/null") {
          currentFile.status = "added";
        }
        currentFile.oldPath = parsed;
        continue;
      }
      if (rawLine.startsWith("+++ ")) {
        const parsed = stripDiffPrefix(rawLine.slice(4));
        if (parsed === "/dev/null") {
          currentFile.status = "deleted";
        }
        currentFile.newPath = parsed;
        continue;
      }
    }

    const hunkMatch = rawLine.match(HUNK_HEADER_RE);
    if (hunkMatch) {
      oldCursor = Number.parseInt(hunkMatch[1] ?? "1", 10);
      const oldLines = Number.parseInt(hunkMatch[2] ?? "1", 10);
      newCursor = Number.parseInt(hunkMatch[3] ?? "1", 10);
      const newLines = Number.parseInt(hunkMatch[4] ?? "1", 10);
      currentHunk = {
        header: rawLine,
        oldStart: oldCursor,
        oldLines,
        newStart: newCursor,
        newLines,
        sectionContext: hunkMatch[5]?.trim() || undefined,
        lines: [],
      };
      currentFile.hunks.push(currentHunk);
      continue;
    }

    if (currentHunk) {
      if (rawLine.startsWith("\\ No newline at end of file")) {
        continue;
      }
      if (rawLine.startsWith("+") && !rawLine.startsWith("+++ ")) {
        currentHunk.lines.push({
          type: "add",
          content: rawLine.slice(1),
          oldLineNumber: null,
          newLineNumber: newCursor,
        });
        newCursor += 1;
        currentFile.additions += 1;
      } else if (rawLine.startsWith("-") && !rawLine.startsWith("--- ")) {
        currentHunk.lines.push({
          type: "delete",
          content: rawLine.slice(1),
          oldLineNumber: oldCursor,
          newLineNumber: null,
        });
        oldCursor += 1;
        currentFile.deletions += 1;
      } else if (rawLine.startsWith(" ")) {
        currentHunk.lines.push({
          type: "context",
          content: rawLine.slice(1),
          oldLineNumber: oldCursor,
          newLineNumber: newCursor,
        });
        oldCursor += 1;
        newCursor += 1;
      }
    }
  }

  finalizeFile();

  const totalAdditions = files.reduce((acc, f) => acc + f.additions, 0);
  const totalDeletions = files.reduce((acc, f) => acc + f.deletions, 0);
  const subsystemSet = new Set<SubsystemTag>();
  const symbolChanges: SymbolChange[] = [];

  for (const f of files) {
    for (const s of f.subsystems) subsystemSet.add(s);
    symbolChanges.push(...f.symbolChanges);
  }

  return {
    files,
    totalAdditions,
    totalDeletions,
    touchedSubsystems: [...subsystemSet],
    symbolChanges,
  };
}
