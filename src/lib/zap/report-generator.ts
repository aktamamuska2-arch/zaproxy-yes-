import { ENGINE_VERSION } from "./engine/evidence";
import {
  CONFIDENCE_LABELS,
  RISK_LABELS,
  RiskLevel,
  ZapAlert,
} from "./types";

function escapeXml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function sarifLevel(risk: RiskLevel): "error" | "warning" | "note" {
  if (risk === 3) return "error";
  if (risk === 2) return "warning";
  return "note";
}

export function generateSarifReport(
  siteName: string,
  alerts: ZapAlert[]
): string {
  const activeAlerts = alerts.filter((a) => a.confidence > 0);
  const rulesMap = new Map<string, ZapAlert>();
  for (const a of activeAlerts) {
    const ruleId = `AW-${a.pluginId}`;
    if (!rulesMap.has(ruleId)) rulesMap.set(ruleId, a);
  }

  const sarif = {
    $schema:
      "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "AppSec Workbench",
            version: ENGINE_VERSION,
            informationUri: "https://owasp.org/www-project-top-ten/",
            rules: Array.from(rulesMap.entries()).map(([ruleId, sample]) => ({
              id: ruleId,
              name: sample.name,
              shortDescription: { text: sample.name },
              fullDescription: { text: sample.description || sample.name },
              help: { text: sample.solution || "Apply secure input/output handling." },
              properties: {
                cwe: `CWE-${sample.cweId}`,
                ...(sample.owaspTop10 ? { owasp: sample.owaspTop10 } : {}),
                ...(sample.asvs ? { asvs: sample.asvs } : {}),
                ...(sample.cvssScore !== undefined
                  ? { "security-severity": String(sample.cvssScore) }
                  : {}),
              },
            })),
          },
        },
        results: activeAlerts.map((a) => ({
          ruleId: `AW-${a.pluginId}`,
          level: sarifLevel(a.risk),
          message: {
            text: `${a.name} (${a.verificationStatus || "SUSPECTED"}) on ${a.method} ${a.uri}${
              a.param ? ` parameter '${a.param}'` : ""
            }`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: a.uri,
                },
              },
              logicalLocations: [
                {
                  name: `${a.method} ${a.uri}`,
                  kind: "endpoint",
                },
              ],
            },
          ],
          partialFingerprints: {
            primaryLocationLineHash:
              a.artifactHash || `${a.pluginId}:${a.method}:${a.uri}:${a.param}`,
          },
          properties: {
            site: siteName,
            verificationStatus: a.verificationStatus || "SUSPECTED",
            confidence: CONFIDENCE_LABELS[a.confidence],
            cvssVector: a.cvssVector,
            cvssScore: a.cvssScore,
            cweId: a.cweId,
            owaspTop10: a.owaspTop10,
            asvs: a.asvs,
            evidence: a.evidence,
            curlReplay: a.curlReplay,
          },
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

export function generateJunitXmlReport(
  siteName: string,
  alerts: ZapAlert[]
): string {
  const activeAlerts = alerts.filter((a) => a.confidence > 0);
  const failures = activeAlerts.filter((a) => a.risk >= 2);
  const testcases = activeAlerts
    .map((a) => {
      const name = `${a.name} [${a.method} ${a.uri}]`;
      if (a.risk >= 2) {
        return `    <testcase classname="${escapeXml(siteName)}" name="${escapeXml(name)}">
      <failure message="${escapeXml(
        `${RISK_LABELS[a.risk]} (${a.verificationStatus || "SUSPECTED"}) - CWE-${a.cweId}`
      )}" type="SecurityFinding">${escapeXml(
          `Param: ${a.param || "-"}\nEvidence: ${a.evidence || "-"}\nSolution: ${a.solution}`
        )}</failure>
    </testcase>`;
      }
      return `    <testcase classname="${escapeXml(siteName)}" name="${escapeXml(name)}" />`;
    })
    .join("\n");

  return `<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="AppSec Workbench Security Gate" tests="${activeAlerts.length}" failures="${failures.length}">
  <testsuite name="${escapeXml(siteName)}" tests="${activeAlerts.length}" failures="${failures.length}">
${testcases}
  </testsuite>
</testsuites>
`;
}

export function generateCycloneDxReport(
  siteName: string,
  alerts: ZapAlert[]
): string {
  const activeAlerts = alerts.filter((a) => a.confidence > 0);
  const doc = {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: [
        {
          vendor: "AppSec Workbench",
          name: ENGINE_VERSION,
        },
      ],
      component: {
        type: "application",
        name: siteName,
      },
    },
    vulnerabilities: activeAlerts.map((a) => ({
      id: `AW-${a.pluginId}-${a.cweId}`,
      source: {
        name: "AppSec Workbench",
      },
      ratings: [
        {
          score: a.cvssScore ?? (a.risk === 3 ? 8.0 : a.risk === 2 ? 5.3 : 3.1),
          severity: RISK_LABELS[a.risk].toLowerCase(),
          method: "CVSSv31",
          vector: a.cvssVector || undefined,
        },
      ],
      cwes: a.cweId > 0 ? [a.cweId] : [],
      description: a.description,
      recommendation: a.solution,
      analysis: {
        state:
          a.verificationStatus === "CONFIRMED" ? "exploitable" : "in_triage",
        detail: `${a.method} ${a.uri} (${a.param || "endpoint"})`,
      },
    })),
  };

  return JSON.stringify(doc, null, 2);
}

export function generateZapXmlReport(
  siteName: string,
  alerts: ZapAlert[]
): string {
  const activeAlerts = alerts.filter((a) => a.confidence > 0);
  const grouped = new Map<string, ZapAlert[]>();

  for (const alert of activeAlerts) {
    const key = `${alert.pluginId}:${alert.name}`;
    const list = grouped.get(key) || [];
    list.push(alert);
    grouped.set(key, list);
  }

  const generatedAt = new Date().toUTCString();
  const alertItemsXml = Array.from(grouped.values())
    .map((group) => {
      const first = group[0];
      const instances = group
        .map(
          (inst) => `      <instance>
        <uri>${escapeXml(inst.uri)}</uri>
        <method>${escapeXml(inst.method)}</method>
        <param>${escapeXml(inst.param)}</param>
        <attack>${escapeXml(inst.attack)}</attack>
        <evidence>${escapeXml(inst.evidence)}</evidence>
        <otherinfo>${escapeXml(inst.otherInfo)}</otherinfo>
        <verification>${escapeXml(inst.verificationStatus || "SUSPECTED")}</verification>
      </instance>`
        )
        .join("\n");

      return `    <alertitem>
      <pluginid>${first.pluginId}</pluginid>
      <alertRef>${escapeXml(first.alertRef)}</alertRef>
      <alert>${escapeXml(first.name)}</alert>
      <name>${escapeXml(first.name)}</name>
      <riskcode>${first.risk}</riskcode>
      <confidence>${first.confidence}</confidence>
      <riskdesc>${RISK_LABELS[first.risk]} (${CONFIDENCE_LABELS[first.confidence]})</riskdesc>
      <cvssScore>${first.cvssScore ?? ""}</cvssScore>
      <cvssVector>${escapeXml(first.cvssVector || "")}</cvssVector>
      <owaspTop10>${escapeXml(first.owaspTop10 || "")}</owaspTop10>
      <desc>${escapeXml(first.description)}</desc>
      <instances>
${instances}
      </instances>
      <count>${group.length}</count>
      <solution>${escapeXml(first.solution)}</solution>
      <reference>${escapeXml(first.reference)}</reference>
      <cweid>${first.cweId}</cweid>
      <wascid>${first.wascId}</wascid>
      <sourceid>${first.source}</sourceid>
    </alertitem>`;
    })
    .join("\n");

  return `<?xml version="1.0" encoding="UTF-8"?>
<AppSecReport engine="${escapeXml(ENGINE_VERSION)}" generated="${escapeXml(generatedAt)}">
  <site name="${escapeXml(siteName)}" host="${escapeXml(siteName)}" ssl="${siteName.startsWith("https")}">
    <alerts>
${alertItemsXml}
    </alerts>
  </site>
</AppSecReport>
`;
}

export function generateZapMarkdownReport(
  siteName: string,
  alerts: ZapAlert[]
): string {
  const activeAlerts = alerts.filter((a) => a.confidence > 0);
  const counts: Record<RiskLevel, number> = { 3: 0, 2: 0, 1: 0, 0: 0 };
  for (const a of activeAlerts) counts[a.risk] += 1;

  const lines = [
    `# AppSec Workbench Security Scan Report`,
    ``,
    `- **Target:** ${siteName}`,
    `- **Engine:** ${ENGINE_VERSION}`,
    `- **Generated:** ${new Date().toISOString()}`,
    `- **Findings:** High (${counts[3]}), Medium (${counts[2]}), Low (${counts[1]}), Informational (${counts[0]})`,
    ``,
    `## Alert Summary`,
    ``,
    `| Risk | Status | Alert | CVSS | CWE | OWASP | URI |`,
    `| --- | --- | --- | --- | --- | --- | --- |`,
    ...activeAlerts.map(
      (a) =>
        `| ${RISK_LABELS[a.risk]} | ${a.verificationStatus || "SUSPECTED"} | ${a.name} | ${a.cvssScore ?? "-"} | CWE-${a.cweId} | ${a.owaspTop10 || "-"} | \`${a.method} ${a.uri}\` |`
    ),
    ``,
    `## Detailed Findings`,
    ``,
    ...activeAlerts.flatMap((a) => [
      `### [${RISK_LABELS[a.risk]} · ${a.verificationStatus || "SUSPECTED"}] ${a.name}`,
      `- **URI:** \`${a.method} ${a.uri}\``,
      `- **Confidence:** ${CONFIDENCE_LABELS[a.confidence]} · **CWE-${a.cweId}** · **${a.owaspTop10 || "OWASP"}** · **CVSS:** ${a.cvssScore ?? "-"} \`${a.cvssVector || ""}\``,
      a.param ? `- **Parameter:** \`${a.param}\`` : ``,
      a.attack ? `- **Attack Payload:** \`${a.attack}\`` : ``,
      a.evidence ? `- **Evidence:** \`${a.evidence}\`` : ``,
      a.curlReplay ? `- **Replay Command:** \`${a.curlReplay}\`` : ``,
      ``,
      `**Description:** ${a.description}`,
      ``,
      `**Solution:** ${a.solution}`,
      ``,
    ]),
  ].filter((line) => line !== undefined);

  return lines.join("\n");
}

export function generateZapHtmlReport(
  siteName: string,
  alerts: ZapAlert[]
): string {
  const activeAlerts = alerts.filter((a) => a.confidence > 0);
  const counts: Record<RiskLevel, number> = { 3: 0, 2: 0, 1: 0, 0: 0 };
  for (const a of activeAlerts) counts[a.risk] += 1;

  const rows = activeAlerts
    .map(
      (a) => `<tr>
  <td>${escapeHtml(RISK_LABELS[a.risk])}<br><small>${escapeHtml(a.verificationStatus || "SUSPECTED")}</small></td>
  <td><strong>${escapeHtml(a.name)}</strong><br><small>CWE-${a.cweId} · ${escapeHtml(a.owaspTop10 || "")} · CVSS ${escapeHtml(String(a.cvssScore ?? "-"))}</small></td>
  <td><code>${escapeHtml(a.method)} ${escapeHtml(a.uri)}</code></td>
  <td><code>${escapeHtml(a.param || "-")}</code></td>
  <td>${escapeHtml(a.solution)}</td>
</tr>`
    )
    .join("\n");

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>AppSec Workbench Report - ${escapeHtml(siteName)}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; margin: 32px; line-height: 1.5; }
  h1 { margin-bottom: 4px; }
  .meta { color: #475569; font-size: 14px; margin-bottom: 24px; }
  .summary { display: grid; grid-template-columns: repeat(4, minmax(120px, 1fr)); gap: 12px; margin-bottom: 24px; }
  .stat { border: 1px solid #cbd5e1; border-radius: 6px; padding: 12px; }
  .stat b { display: block; font-size: 24px; }
  table { width: 100%; border-collapse: collapse; font-size: 14px; }
  th, td { border: 1px solid #cbd5e1; padding: 10px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; }
  code { font-family: monospace; font-size: 12px; word-break: break-all; }
</style>
</head>
<body>
  <h1>AppSec Workbench Security Report</h1>
  <div class="meta">Site: ${escapeHtml(siteName)} · Engine: ${escapeHtml(ENGINE_VERSION)} · Generated: ${escapeHtml(new Date().toUTCString())}</div>
  <div class="summary">
    <div class="stat"><span>High</span><b>${counts[3]}</b></div>
    <div class="stat"><span>Medium</span><b>${counts[2]}</b></div>
    <div class="stat"><span>Low</span><b>${counts[1]}</b></div>
    <div class="stat"><span>Informational</span><b>${counts[0]}</b></div>
  </div>
  <table>
    <thead>
      <tr><th>Risk / Status</th><th>Alert</th><th>URL</th><th>Parameter</th><th>Solution</th></tr>
    </thead>
    <tbody>
      ${rows}
    </tbody>
  </table>
</body>
</html>`;
}
