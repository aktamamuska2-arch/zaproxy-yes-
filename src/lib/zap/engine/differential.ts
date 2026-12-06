import { parse as parseHtml } from "node-html-parser";
import { HttpMessageRecord } from "../types";

export interface BaselineStats {
  sampleCount: number;
  statusCode: number;
  meanLength: number;
  meanLatencyMs: number;
  stdDevLatencyMs: number;
  domSignature: string;
  sampleBody: string;
}

export function extractDomSignature(body: string, contentType: string): string {
  if (!contentType.toLowerCase().includes("html") && !body.trim().startsWith("<")) {
    return "";
  }
  try {
    const root = parseHtml(body);
    const tags: string[] = [];
    const walk = (node: ReturnType<typeof parseHtml>, depth: number) => {
      if (depth > 4 || tags.length > 80) return;
      for (const child of node.childNodes) {
        if ("rawTagName" in child && child.rawTagName) {
          tags.push(String(child.rawTagName).toLowerCase());
          walk(child as ReturnType<typeof parseHtml>, depth + 1);
        }
      }
    };
    walk(root, 0);
    return tags.join(",");
  } catch {
    return "";
  }
}

export function computeBaselineStats(
  samples: Omit<HttpMessageRecord, "id">[]
): BaselineStats | null {
  if (samples.length === 0) return null;
  const lengths = samples.map((s) => s.responseBody.length);
  const latencies = samples.map((s) => s.rttMs);

  const meanLength =
    lengths.reduce((acc, n) => acc + n, 0) / Math.max(1, lengths.length);
  const meanLatencyMs =
    latencies.reduce((acc, n) => acc + n, 0) / Math.max(1, latencies.length);
  const variance =
    latencies.reduce((acc, n) => acc + (n - meanLatencyMs) ** 2, 0) /
    Math.max(1, latencies.length);

  return {
    sampleCount: samples.length,
    statusCode: samples[0].statusCode,
    meanLength,
    meanLatencyMs,
    stdDevLatencyMs: Math.sqrt(variance),
    domSignature: extractDomSignature(samples[0].responseBody, samples[0].contentType),
    sampleBody: samples[0].responseBody,
  };
}

export function isStatisticallyDifferent(
  a: Omit<HttpMessageRecord, "id">,
  b: { statusCode: number; responseBody: string; contentType: string }
): boolean {
  if (a.statusCode !== b.statusCode) return true;
  const lenDelta = Math.abs(a.responseBody.length - b.responseBody.length);
  const maxLen = Math.max(a.responseBody.length, b.responseBody.length, 1);
  if (lenDelta > 20 && lenDelta / maxLen > 0.08 && a.responseBody !== b.responseBody) {
    return true;
  }
  const sigA = extractDomSignature(a.responseBody, a.contentType);
  const sigB = extractDomSignature(b.responseBody, b.contentType);
  if (sigA && sigB && sigA !== sigB) {
    return true;
  }
  return false;
}

export function isLatencyAnomalous(
  baseline: BaselineStats,
  probeLatencyMs: number,
  injectedDelayMs = 800
): boolean {
  const threshold = Math.max(
    baseline.meanLatencyMs + injectedDelayMs * 0.75,
    baseline.meanLatencyMs + baseline.stdDevLatencyMs * 3
  );
  return probeLatencyMs >= threshold;
}

export type XssReflectionContext =
  | "NONE"
  | "ESCAPED_TEXT"
  | "ELEMENT_INJECTION"
  | "ATTRIBUTE_INJECTION"
  | "SCRIPT_CONTEXT";

export function inspectXssReflectionContext(
  html: string,
  options: {
    tagCanary?: string;
    attrName?: string;
    scriptCanary?: string;
  }
): { context: XssReflectionContext; evidence: string } {
  const root = parseHtml(html);

  if (options.tagCanary) {
    const tagName = options.tagCanary.toLowerCase();
    const injectedEl = root.querySelector(tagName);
    if (injectedEl) {
      return {
        context: "ELEMENT_INJECTION",
        evidence: injectedEl.outerHTML.slice(0, 180),
      };
    }
  }

  if (options.attrName) {
    const attrSelector = `[${options.attrName}]`;
    const attrEl = root.querySelector(attrSelector);
    if (attrEl) {
      return {
        context: "ATTRIBUTE_INJECTION",
        evidence: attrEl.outerHTML.slice(0, 180),
      };
    }
  }

  if (options.scriptCanary) {
    for (const scriptEl of root.querySelectorAll("script")) {
      const code = scriptEl.textContent || "";
      if (code.includes(options.scriptCanary)) {
        return {
          context: "SCRIPT_CONTEXT",
          evidence: code.slice(0, 180),
        };
      }
    }
  }

  const canary = options.tagCanary || options.attrName || options.scriptCanary || "";
  if (canary && html.includes(canary)) {
    return {
      context: "ESCAPED_TEXT",
      evidence: "",
    };
  }

  return { context: "NONE", evidence: "" };
}
