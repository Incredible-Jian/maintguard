import { parseUnifiedDiff } from "./diff-parser.js";
import type { ConventionalCommitEntry, ReleasePlanReport } from "./types.js";

const CONVENTIONAL_RE = /^([a-zA-Z]+)(?:\(([^)]+)\))?(!)?:\s*(.+)$/;

export interface RawCommitInput {
  sha: string;
  subject: string;
  body?: string;
  author?: string;
}

export function parseConventionalCommit(raw: RawCommitInput): ConventionalCommitEntry {
  const body = raw.body ?? "";
  const match = raw.subject.trim().match(CONVENTIONAL_RE);
  const prMatch = raw.subject.match(/\(#(\d+)\)/);

  const breakingFooterMatch = body.match(/^BREAKING[ -]CHANGE:\s*(.+)$/m);

  if (match) {
    const type = (match[1] ?? "chore").toLowerCase();
    const scope = match[2];
    const bang = Boolean(match[3]);
    const subject = (match[4] ?? raw.subject).trim();
    const breaking = bang || Boolean(breakingFooterMatch);

    return {
      sha: raw.sha.slice(0, 7),
      type,
      scope,
      subject,
      body,
      breaking,
      breakingNote: breakingFooterMatch?.[1]?.trim() ?? (bang ? subject : undefined),
      author: raw.author,
      prNumber: prMatch?.[1],
    };
  }

  return {
    sha: raw.sha.slice(0, 7),
    type: "other",
    subject: raw.subject.trim(),
    body,
    breaking: Boolean(breakingFooterMatch),
    breakingNote: breakingFooterMatch?.[1]?.trim(),
    author: raw.author,
    prNumber: prMatch?.[1],
  };
}

export function incrementSemver(
  currentVersion: string,
  bump: "major" | "minor" | "patch"
): string {
  const cleaned = currentVersion.trim().replace(/^v/i, "");
  const parts = cleaned.split("-")[0]?.split(".").map((n) => Number.parseInt(n, 10)) ?? [
    0, 1, 0,
  ];
  const major = Number.isFinite(parts[0]) ? (parts[0] as number) : 0;
  const minor = Number.isFinite(parts[1]) ? (parts[1] as number) : 0;
  const patch = Number.isFinite(parts[2]) ? (parts[2] as number) : 0;

  if (bump === "major") {
    // For 0.x pre-1.0 repositories, breaking changes still bump major if >=1.0.0, or bump minor on 0.x if preferred;
    // standard SemVer 2.0 bumps major to >=1.0.0 or next major. Let's follow strict SemVer major bump when >=1, or 0.(minor+1).0 -> wait: standard SemVer major bump is clearest!
    return major === 0 ? `0.${minor + 1}.0` : `${major + 1}.0.0`;
  }
  if (bump === "minor") {
    return `${major}.${minor + 1}.0`;
  }
  return `${major}.${minor}.${patch + 1}`;
}

export function generateReleasePlan(options: {
  currentVersion: string;
  commits: RawCommitInput[];
  rangeDiffText?: string;
  releaseDate?: string;
}): ReleasePlanReport {
  const parsedCommits = options.commits.map(parseConventionalCommit);
  const silentBreakingWarnings: string[] = [];
  const bumpReasons: string[] = [];

  const declaredBreaking = parsedCommits.filter((c) => c.breaking);
  const features = parsedCommits.filter((c) => c.type === "feat");
  const fixes = parsedCommits.filter((c) => c.type === "fix" || c.type === "perf");
  const securityFixes = parsedCommits.filter(
    (c) =>
      c.type === "security" ||
      c.scope?.toLowerCase() === "security" ||
      /\b(cve-\d{4}-\d+|security|vulnerability|xss|injection|advisory)\b/i.test(
        `${c.subject} ${c.body}`
      )
  );

  let diffBreakingCount = 0;
  if (options.rangeDiffText) {
    const diff = parseUnifiedDiff(options.rangeDiffText);
    const breakingSymbols = diff.symbolChanges.filter((s) => s.potentiallyBreaking);
    diffBreakingCount = breakingSymbols.length;

    if (breakingSymbols.length > 0 && declaredBreaking.length === 0) {
      for (const sym of breakingSymbols) {
        silentBreakingWarnings.push(
          `Undeclared public symbol ${sym.changeType}: \`${sym.symbol}\` in \`${sym.file}:${sym.line}\` (no commit marked BREAKING CHANGE or '!')`
        );
      }
    }
  }

  let bumpType: "major" | "minor" | "patch" = "patch";
  if (declaredBreaking.length > 0 || diffBreakingCount > 0) {
    bumpType = "major";
    if (declaredBreaking.length > 0) {
      bumpReasons.push(`${declaredBreaking.length} commit(s) declared breaking changes`);
    }
    if (diffBreakingCount > 0) {
      bumpReasons.push(
        `Diff symbol analyzer detected ${diffBreakingCount} breaking exported signature change(s)`
      );
    }
  } else if (features.length > 0) {
    bumpType = "minor";
    bumpReasons.push(`${features.length} new feature commit(s) (` + "`feat`" + `)`);
  } else {
    bumpReasons.push(
      `${fixes.length} fix/performance commit(s) and maintenance updates`
    );
  }

  const nextVersion = incrementSemver(options.currentVersion, bumpType);
  const dateStr = options.releaseDate ?? new Date().toISOString().slice(0, 10);

  const md: string[] = [`## v${nextVersion} (${dateStr})`, ``];

  if (silentBreakingWarnings.length > 0) {
    md.push(`> [!WARNING]`, `> **Silent Breaking Changes Detected by MaintGuard Diff Analyzer:**`);
    for (const w of silentBreakingWarnings) {
      md.push(`> - ${w}`);
    }
    md.push(``);
  }

  if (declaredBreaking.length > 0) {
    md.push(`### Breaking Changes`);
    for (const c of declaredBreaking) {
      md.push(`- **${c.scope ? `${c.scope}: ` : ""}${c.breakingNote ?? c.subject}** (\`${c.sha}\`)`);
    }
    md.push(``);
  }

  if (securityFixes.length > 0) {
    md.push(`### Security Fixes`);
    for (const c of securityFixes) {
      md.push(`- ${c.scope ? `**${c.scope}:** ` : ""}${c.subject} (\`${c.sha}\`)`);
    }
    md.push(``);
  }

  if (features.length > 0) {
    md.push(`### Features`);
    for (const c of features) {
      md.push(`- ${c.scope ? `**${c.scope}:** ` : ""}${c.subject} (\`${c.sha}\`)`);
    }
    md.push(``);
  }

  if (fixes.length > 0) {
    md.push(`### Bug Fixes & Performance`);
    for (const c of fixes) {
      md.push(`- ${c.scope ? `**${c.scope}:** ` : ""}${c.subject} (\`${c.sha}\`)`);
    }
    md.push(``);
  }

  const others = parsedCommits.filter(
    (c) => !["feat", "fix", "perf", "security"].includes(c.type) && !c.breaking
  );
  if (others.length > 0) {
    md.push(`### Maintenance & Documentation`);
    for (const c of others) {
      md.push(`- ${c.subject} (\`${c.sha}\`)`);
    }
    md.push(``);
  }

  return {
    currentVersion: options.currentVersion.replace(/^v/i, ""),
    nextVersion,
    bumpType,
    bumpReasons,
    silentBreakingWarnings,
    stats: {
      totalCommits: parsedCommits.length,
      features: features.length,
      fixes: fixes.length,
      securityFixes: securityFixes.length,
      breakingChanges: declaredBreaking.length + silentBreakingWarnings.length,
    },
    commits: parsedCommits,
    changelogMarkdown: md.join("\n").trim(),
  };
}
