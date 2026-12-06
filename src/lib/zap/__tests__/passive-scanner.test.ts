import { describe, it, expect } from "vitest";
import {
  applyAutoTags,
  extractParamsFromMessage,
  runPassiveScanOnMessage,
} from "../passive-scanner";
import { DEFAULT_AUTO_TAG_RULES, DEFAULT_PASSIVE_RULES } from "../policies";
import { HttpMessageRecord } from "../types";

function makeMessage(overrides: Partial<HttpMessageRecord> = {}): HttpMessageRecord {
  return {
    id: 1,
    timestamp: new Date().toISOString(),
    method: "GET",
    uri: "https://example.com/login?next=/home",
    host: "https://example.com",
    path: "/login",
    query: "next=/home",
    requestHeaders: [{ name: "Cookie", value: "session_id=abc123" }],
    requestBody: "",
    statusCode: 200,
    reasonPhrase: "OK",
    responseHeaders: [
      { name: "Content-Type", value: "text/html; charset=utf-8" },
      { name: "X-Powered-By", value: "Express" },
      { name: "Set-Cookie", value: "session_id=abc123; Path=/" },
    ],
    responseBody: `<!DOCTYPE html><html><body>
      <!-- TODO: remove hardcoded debug password -->
      <form method="POST" action="/login"><input name="user" /></form>
    </body></html>`,
    contentType: "text/html; charset=utf-8",
    rttMs: 12,
    sizeBytes: 180,
    historyType: "MANUAL",
    tags: [],
    note: "",
    params: [],
    ...overrides,
  };
}

describe("Passive Scanner & Parameter Extraction", () => {
  it("flags missing security headers, weak cookies, server leaks, missing CSRF tokens, and suspicious comments", () => {
    const msg = makeMessage();
    const alerts = runPassiveScanOnMessage(msg, DEFAULT_PASSIVE_RULES, [
      "csrf_token",
      "_csrf",
    ]);
    const pluginIds = new Set(alerts.map((a) => a.pluginId));

    expect(pluginIds.has(10038)).toBe(true); // Missing CSP
    expect(pluginIds.has(10020)).toBe(true); // Missing Anti-clickjacking
    expect(pluginIds.has(10021)).toBe(true); // Missing X-Content-Type-Options
    expect(pluginIds.has(10035)).toBe(true); // Missing HSTS
    expect(pluginIds.has(10010)).toBe(true); // Cookie No HttpOnly
    expect(pluginIds.has(10054)).toBe(true); // Cookie without SameSite
    expect(pluginIds.has(10036)).toBe(true); // X-Powered-By leak
    expect(pluginIds.has(10202)).toBe(true); // Missing Anti-CSRF token
    expect(pluginIds.has(10027)).toBe(true); // Suspicious comment
  });

  it("suppresses header/cookie alerts when properly hardened", () => {
    const msg = makeMessage({
      responseHeaders: [
        { name: "Content-Type", value: "text/html" },
        {
          name: "Content-Security-Policy",
          value: "default-src 'self'; frame-ancestors 'none'",
        },
        { name: "X-Content-Type-Options", value: "nosniff" },
        { name: "Strict-Transport-Security", value: "max-age=31536000" },
        {
          name: "Set-Cookie",
          value: "session_id=xyz; HttpOnly; SameSite=Strict; Secure",
        },
      ],
      responseBody: `<!DOCTYPE html><html><body><form method="POST"><input type="hidden" name="csrf_token" value="t1" /></form></body></html>`,
    });

    const alerts = runPassiveScanOnMessage(msg, DEFAULT_PASSIVE_RULES, [
      "csrf_token",
    ]);
    expect(alerts).toHaveLength(0);
  });

  it("extracts URL, JSON, form, and cookie parameters and applies auto-tags", () => {
    const jsonParams = extractParamsFromMessage(
      "https://example.com/api/items?page=2",
      [
        { name: "Content-Type", value: "application/json" },
        { name: "Cookie", value: "prefs=dark" },
      ],
      JSON.stringify({ category: "books", limit: 10 })
    );

    expect(jsonParams).toEqual([
      { name: "page", value: "2", type: "URL" },
      { name: "category", value: "books", type: "JSON" },
      { name: "limit", value: "10", type: "JSON" },
      { name: "prefs", value: "dark", type: "COOKIE" },
    ]);

    const tagged = applyAutoTags(makeMessage(), DEFAULT_AUTO_TAG_RULES);
    expect(tagged).toContain("Form");
    expect(tagged).toContain("Auth");
    expect(tagged).toContain("Set-Cookie");
  });
});
