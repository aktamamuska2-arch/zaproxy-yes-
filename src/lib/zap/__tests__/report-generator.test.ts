import { describe, it, expect } from "vitest";
import {
  generateZapHtmlReport,
  generateZapMarkdownReport,
  generateZapXmlReport,
} from "../report-generator";
import { ZapAlert } from "../types";

const sampleAlerts: ZapAlert[] = [
  {
    id: "alert-1",
    pluginId: 40012,
    alertRef: "40012-1",
    name: "Cross Site Scripting (Reflected)",
    risk: 3,
    confidence: 3,
    source: "ACTIVE",
    uri: "https://example.com/search?q=1",
    method: "GET",
    param: "q",
    attack: "<script>alert(1)</script>",
    evidence: "<script>alert(1)</script>",
    inputVector: "URL Query",
    description: "Reflected <unsafe> HTML output.",
    otherInfo: "",
    solution: "Encode output before rendering (<script>alert(1)</script>).",
    reference: "https://example.com/ref",
    cweId: 79,
    wascId: 8,
    historyId: 1,
    tags: {},
    timestamp: "2026-01-01T00:00:00.000Z",
  },
  {
    id: "alert-fp",
    pluginId: 10021,
    alertRef: "10021-1",
    name: "False Positive Entry",
    risk: 1,
    confidence: 0,
    source: "PASSIVE",
    uri: "https://example.com/",
    method: "GET",
    param: "",
    attack: "",
    evidence: "",
    inputVector: "",
    description: "Should be omitted from reports.",
    otherInfo: "",
    solution: "",
    reference: "",
    cweId: 693,
    wascId: 15,
    historyId: 2,
    tags: {},
    timestamp: "2026-01-01T00:00:00.000Z",
  },
];

describe("Report Generator", () => {
  it("escapes HTML and XML payloads safely and excludes false positives", () => {
    const xml = generateZapXmlReport("https://example.com", sampleAlerts);
    expect(xml).toContain("<AppSecReport engine=\"AppSec-Workbench/1.0\"");
    expect(xml).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(xml).not.toContain("False Positive Entry");

    const html = generateZapHtmlReport("https://example.com", sampleAlerts);
    expect(html).toContain("AppSec Workbench Security Report");
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).not.toContain("False Positive Entry");

    const md = generateZapMarkdownReport("https://example.com", sampleAlerts);
    expect(md).toContain("# AppSec Workbench Security Scan Report");
    expect(md).toContain("Cross Site Scripting (Reflected)");
    expect(md).not.toContain("False Positive Entry");
  });
});
