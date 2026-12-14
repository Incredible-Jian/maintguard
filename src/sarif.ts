import type { SecurityFinding, Severity } from "./types.js";

function toSarifLevel(severity: Severity): "error" | "warning" | "note" {
  switch (severity) {
    case "critical":
    case "high":
      return "error";
    case "medium":
      return "warning";
    case "low":
    case "info":
      return "note";
  }
}

function toSecuritySeverityScore(severity: Severity): string {
  switch (severity) {
    case "critical":
      return "9.5";
    case "high":
      return "8.0";
    case "medium":
      return "5.5";
    case "low":
      return "3.0";
    case "info":
      return "1.0";
  }
}

export function findingsToSarif(
  findings: SecurityFinding[],
  toolVersion = "0.2.0"
): Record<string, unknown> {
  const rulesMap = new Map<string, SecurityFinding>();
  for (const f of findings) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, f);
    }
  }

  const rules = [...rulesMap.values()].map((f) => ({
    id: f.ruleId,
    name: f.title.replace(/[^A-Za-z0-9]/g, ""),
    shortDescription: { text: f.title },
    fullDescription: { text: f.description },
    help: {
      text: `${f.description}\n\nRemediation: ${f.remediation}`,
      markdown: `**Description:** ${f.description}\n\n**Remediation:** ${f.remediation}`,
    },
    defaultConfiguration: {
      level: toSarifLevel(f.severity),
    },
    properties: {
      tags: ["security", f.category, ...(f.cwe ? [f.cwe] : [])],
      "security-severity": toSecuritySeverityScore(f.severity),
      precision: f.confidence === "high" ? "high" : "medium",
    },
  }));

  const results = findings.map((f) => ({
    ruleId: f.ruleId,
    level: toSarifLevel(f.severity),
    message: {
      text: `${f.title}: ${f.description} (Remediation: ${f.remediation})`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: f.file.replace(/\\/g, "/"),
            uriBaseId: "%SRCROOT%",
          },
          region: {
            startLine: Math.max(1, f.line),
            ...(f.endLine ? { endLine: Math.max(f.line, f.endLine) } : {}),
            snippet: {
              text: f.snippet,
            },
          },
        },
      },
    ],
  }));

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "MaintGuard",
            informationUri: "https://github.com/Incredible-Jian/maintguard",
            version: toolVersion,
            rules,
          },
        },
        results,
      },
    ],
  };
}
