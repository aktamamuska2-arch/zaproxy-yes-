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
<OWASPZAPReport version="2.16.0" generated="${escapeXml(generatedAt)}">
  <site name="${escapeXml(siteName)}" host="${escapeXml(siteName)}" ssl="${siteName.startsWith("https")}">
    <alerts>
${alertItemsXml}
    </alerts>
  </site>
</OWASPZAPReport>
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
    `# ZAP Security Scan Report`,
    ``,
    `- **Target:** ${siteName}`,
    `- **Generated:** ${new Date().toISOString()}`,
    `- **Findings:** High (${counts[3]}), Medium (${counts[2]}), Low (${counts[1]}), Informational (${counts[0]})`,
    ``,
    `## Alert Summary`,
    ``,
    `| Risk | Alert | CWE | Source | URI | Parameter |`,
    `| --- | --- | --- | --- | --- | --- |`,
    ...activeAlerts.map(
      (a) =>
        `| ${RISK_LABELS[a.risk]} | ${a.name} | CWE-${a.cweId} | ${a.source} | \`${a.method} ${a.uri}\` | \`${a.param || "-"}\` |`
    ),
    ``,
    `## Detailed Findings`,
    ``,
    ...activeAlerts.flatMap((a) => [
      `### [${RISK_LABELS[a.risk]}] ${a.name}`,
      `- **URI:** \`${a.method} ${a.uri}\``,
      `- **Confidence:** ${CONFIDENCE_LABELS[a.confidence]} · **CWE-${a.cweId}** · **WASC-${a.wascId}**`,
      a.param ? `- **Parameter:** \`${a.param}\`` : ``,
      a.attack ? `- **Attack Payload:** \`${a.attack}\`` : ``,
      a.evidence ? `- **Evidence:** \`${a.evidence}\`` : ``,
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
  <td>${escapeHtml(RISK_LABELS[a.risk])}</td>
  <td><strong>${escapeHtml(a.name)}</strong><br><small>CWE-${a.cweId} · WASC-${a.wascId} · ${escapeHtml(a.source)}</small></td>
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
<title>ZAP Scanning Report - ${escapeHtml(siteName)}</title>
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
  <h1>ZAP Security Scanning Report</h1>
  <div class="meta">Site: ${escapeHtml(siteName)} · Generated: ${escapeHtml(new Date().toUTCString())}</div>
  <div class="summary">
    <div class="stat"><span>High</span><b>${counts[3]}</b></div>
    <div class="stat"><span>Medium</span><b>${counts[2]}</b></div>
    <div class="stat"><span>Low</span><b>${counts[1]}</b></div>
    <div class="stat"><span>Informational</span><b>${counts[0]}</b></div>
  </div>
  <table>
    <thead>
      <tr><th>Risk</th><th>Alert</th><th>URL</th><th>Parameter</th><th>Solution</th></tr>
    </thead>
    <tbody>
      ${rows}
    </tbody>
  </table>
</body>
</html>`;
}
