import { describe, it, expect } from "vitest";
import { buildSiteTree } from "../site-tree";
import { HttpMessageRecord, ZapAlert } from "../types";

const baseMessage = (id: number, method: string, uri: string): HttpMessageRecord => ({
  id,
  timestamp: "2026-01-01T00:00:00.000Z",
  method,
  uri,
  host: "https://shop.example.com",
  path: new URL(uri).pathname,
  query: "",
  requestHeaders: [],
  requestBody: "",
  statusCode: 200,
  reasonPhrase: "OK",
  responseHeaders: [],
  responseBody: "",
  contentType: "text/html",
  rttMs: 10,
  sizeBytes: 10,
  historyType: "SPIDER",
  tags: [],
  note: "",
  params: [],
});

const baseAlert = (
  id: string,
  historyId: number,
  risk: 0 | 1 | 2 | 3,
  confidence: 0 | 1 | 2 | 3 | 4,
  uri: string
): ZapAlert => ({
  id,
  pluginId: 40018,
  alertRef: "40018-1",
  name: "SQL Injection",
  risk,
  confidence,
  source: "ACTIVE",
  uri,
  method: "GET",
  param: "q",
  attack: "'",
  evidence: "SQL syntax",
  inputVector: "URL Query",
  description: "desc",
  otherInfo: "",
  solution: "fix",
  reference: "",
  cweId: 89,
  wascId: 19,
  historyId,
  tags: {},
  timestamp: "2026-01-01T00:00:00.000Z",
});

describe("Site Tree builder", () => {
  it("groups routes by host/segment and aggregates active alerts while excluding false positives", () => {
    const messages = [
      baseMessage(1, "GET", "https://shop.example.com/api/products?q=shoe"),
      baseMessage(2, "POST", "https://shop.example.com/api/login"),
    ];
    const alerts = [
      baseAlert("a1", 1, 3, 3, "https://shop.example.com/api/products?q=shoe"),
      baseAlert("a2", 2, 2, 0, "https://shop.example.com/api/login"), // False Positive -> excluded
    ];

    const tree = buildSiteTree(messages, alerts, {
      "https://shop.example.com": false,
    });

    expect(tree).toHaveLength(1);
    const root = tree[0];
    expect(root.name).toBe("https://shop.example.com");
    expect(root.inScope).toBe(false);
    expect(root.alertCounts[3]).toBe(1);
    expect(root.alertCounts[2]).toBe(0);
    expect(root.children[0].name).toBe("api");
    expect(root.children[0].children).toHaveLength(2);
  });
});
