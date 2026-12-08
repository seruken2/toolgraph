const LEVEL_MAP = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
};

export function toSarif(result, artifactUri = "mcp.json") {
  const uniqueRules = [];
  const seen = new Set();
  for (const f of result.findings || []) {
    if (seen.has(f.id)) continue;
    seen.add(f.id);
    uniqueRules.push({
      id: f.id,
      name: f.title,
      shortDescription: { text: f.title },
      fullDescription: { text: f.description },
      help: { text: `${f.exploit}\n\nRemediation: ${f.remediation}` },
      properties: { severity: f.severity, tags: f.controls || [] },
    });
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "toolgraph",
            version: result.version || "0.1.0",
            informationUri: "https://seruken.io/tools/toolgraph",
            rules: uniqueRules,
          },
        },
        results: (result.findings || []).map((f) => ({
          ruleId: f.id,
          level: LEVEL_MAP[f.severity] || "warning",
          message: {
            text: `${f.title}: ${f.description} Remediation: ${f.remediation}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: artifactUri },
                region: {
                  startLine: f.lineStart || 1,
                  endLine: f.lineEnd || f.lineStart || 1,
                },
              },
            },
          ],
          properties: {
            severity: f.severity,
            controls: f.controls || [],
            resource: f.resource || "",
          },
        })),
      },
    ],
  };
}

export function toMarkdown(result) {
  const s = result.summary || { critical: 0, high: 0, medium: 0, low: 0, passed: 0 };
  const lines = [
    `## toolgraph MCP Audit Summary`,
    ``,
    `- **Detected Format:** ${result.detectedFormat}`,
    `- **Posture Score:** ${result.score}/100`,
    `- **Findings:** ${s.critical} Critical · ${s.high} High · ${s.medium} Medium · ${s.low} Low · ${s.passed} Passed`,
    ``,
  ];

  if (result.findings?.length) {
    lines.push(`| Severity | Rule | Finding | Resource |`);
    lines.push(`|---|---|---|---|`);
    for (const f of result.findings) {
      lines.push(
        `| \`${f.severity.toUpperCase()}\` | \`${f.id}\` | ${f.title} | \`${f.resource || "config"}\` |`
      );
    }
    lines.push(``);
  }

  if (result.extras?.trifectas?.length) {
    lines.push(`### Lethal Trifecta Exfiltration Chains (${result.extras.trifectas.length})`);
    lines.push(``);
    for (const t of result.extras.trifectas) {
      lines.push(`- **${t.ingress}** → **${t.sensitive}** → **${t.egress}**`);
    }
    lines.push(``);
  }

  lines.push(`_Generated locally by @seruken/toolgraph (zero telemetry)._`);
  return lines.join("\n");
}
