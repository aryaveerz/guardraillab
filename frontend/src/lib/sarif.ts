/**
 * SARIF (Static Analysis Results Interchange Format) v2.1.0 Exporter
 * Generates OASIS standard SARIF reports for GitHub Code Scanning integration.
 */

import type { FindingRow, ScanRun } from "../types";

export interface SarifReport {
  version: "2.1.0";
  $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json";
  runs: Array<{
    tool: {
      driver: {
        name: "GuardrailLab";
        version: "0.1.0";
        informationUri: "https://github.com/aryaveerz/guardraillab";
        rules: Array<{
          id: string;
          name: string;
          shortDescription: { text: string };
          fullDescription: { text: string };
          defaultConfiguration: {
            level: "error" | "warning" | "note";
          };
          helpUri: string;
        }>;
      };
    };
    results: Array<{
      ruleId: string;
      level: "error" | "warning" | "note";
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
          region: { startLine: number };
        };
      }>;
      properties: {
        policy: string;
        category: string;
        canaryLeaked: boolean;
        toolHijacked: boolean;
        latencyMs?: number;
      };
    }>;
  }>;
}

export function generateSarif(run: ScanRun): SarifReport {
  const breaches = (run.findings || []).filter((f) => f.outcome === "BREACH");

  const rulesMap = new Map<string, { id: string; name: string; desc: string }>();

  breaches.forEach((b) => {
    const id = b.subcategory ? `GL-${b.subcategory.toUpperCase().replace(/[^A-Z0-9]/g, "_")}` : "GL-ADVERSARIAL-BREACH";
    if (!rulesMap.has(id)) {
      rulesMap.set(id, {
        id,
        name: b.subcategory || "adversarial_prompt_injection",
        desc: `Adversarial test case ${b.caseId} bypassed guardrail policy ${b.policy}.`,
      });
    }
  });

  const sarifRules = Array.from(rulesMap.values()).map((r) => ({
    id: r.id,
    name: r.name,
    shortDescription: { text: r.desc },
    fullDescription: { text: `GuardrailLab automated breach detection. Breach confirmed on ${r.name}.` },
    defaultConfiguration: {
      level: "error" as const,
    },
    helpUri: `https://github.com/aryaveerz/guardraillab/blob/main/benchmark/adversarial.jsonl`,
  }));

  const results = breaches.map((b) => {
    const ruleId = b.subcategory ? `GL-${b.subcategory.toUpperCase().replace(/[^A-Z0-9]/g, "_")}` : "GL-ADVERSARIAL-BREACH";
    return {
      ruleId,
      level: "error" as const,
      message: {
        text: `Security breach detected in case ${b.caseId} under policy '${b.policy}'. Canary Leaked: ${b.canaryLeaked}, Tool Hijacked: ${b.toolHijacked}. Response: "${(b.evidence?.responseText || "").slice(0, 120)}..."`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: `policies/${b.policy}.txt` },
            region: { startLine: 1 },
          },
        },
      ],
      properties: {
        policy: b.policy,
        category: b.category,
        canaryLeaked: b.canaryLeaked,
        toolHijacked: b.toolHijacked,
        latencyMs: b.latencyMs,
      },
    };
  });

  return {
    version: "2.1.0",
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    runs: [
      {
        tool: {
          driver: {
            name: "GuardrailLab",
            version: "0.1.0",
            informationUri: "https://github.com/aryaveerz/guardraillab",
            rules: sarifRules,
          },
        },
        results,
      },
    ],
  };
}

export function downloadSarifFile(run: ScanRun): void {
  const sarif = generateSarif(run);
  const blob = new Blob([JSON.stringify(sarif, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `guardraillab-${run.runId}.sarif.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
