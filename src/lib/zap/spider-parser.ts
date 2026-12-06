import { parse as parseHtml } from "node-html-parser";

export interface CrawlItem {
  uri: string;
  method: string;
  body?: string;
  contentType?: string;
  depth: number;
}

export interface SpiderErrorEntry {
  uri: string;
  method: string;
  reason: string;
}

export function resolveSameOrigin(rawRef: string, baseUrl: URL): string | null {
  const trimmed = rawRef.trim();
  if (
    !trimmed ||
    trimmed.startsWith("#") ||
    trimmed.startsWith("javascript:") ||
    trimmed.startsWith("mailto:") ||
    trimmed.startsWith("data:")
  ) {
    return null;
  }
  try {
    const resolved = new URL(trimmed, baseUrl);
    if (resolved.origin !== baseUrl.origin) return null;
    if (resolved.protocol !== "http:" && resolved.protocol !== "https:") return null;
    resolved.hash = "";
    return resolved.toString();
  } catch {
    return null;
  }
}

export function extractHtmlCrawlTargets(html: string, pageUrl: string): CrawlItem[] {
  const discovered: CrawlItem[] = [];
  const root = parseHtml(html);

  let effectiveBase = new URL(pageUrl);
  const baseTag = root.querySelector("base[href]");
  if (baseTag) {
    const baseHref = baseTag.getAttribute("href");
    if (baseHref) {
      try {
        const candidate = new URL(baseHref, effectiveBase);
        if (candidate.origin === effectiveBase.origin) {
          effectiveBase = candidate;
        }
      } catch {
        // ignore invalid base tag
      }
    }
  }

  for (const anchor of root.querySelectorAll("a[href]")) {
    const href = anchor.getAttribute("href");
    if (!href) continue;
    const resolved = resolveSameOrigin(href, effectiveBase);
    if (resolved) {
      discovered.push({ uri: resolved, method: "GET", depth: 1 });
    }
  }

  for (const el of root.querySelectorAll("script[src], iframe[src]")) {
    const src = el.getAttribute("src");
    if (!src) continue;
    const resolved = resolveSameOrigin(src, effectiveBase);
    if (resolved) {
      discovered.push({ uri: resolved, method: "GET", depth: 1 });
    }
  }

  for (const form of root.querySelectorAll("form")) {
    const rawAction = form.getAttribute("action") || pageUrl;
    const formMethod = (form.getAttribute("method") || "GET").toUpperCase();
    const resolved = resolveSameOrigin(rawAction, effectiveBase);
    if (!resolved) continue;

    const actionUrl = new URL(resolved);
    const inputParams = new URLSearchParams();
    for (const field of form.querySelectorAll("input, select, textarea")) {
      const name = field.getAttribute("name");
      if (!name) continue;
      const type = (field.getAttribute("type") || "").toLowerCase();
      if (type === "submit" || type === "button" || type === "reset") continue;
      const val = field.getAttribute("value") || (type === "email" ? "test@example.com" : "test");
      inputParams.set(name, val);
    }

    if (formMethod === "POST") {
      discovered.push({
        uri: actionUrl.toString(),
        method: "POST",
        body: inputParams.toString(),
        contentType: "application/x-www-form-urlencoded",
        depth: 1,
      });
    } else {
      inputParams.forEach((v, k) => {
        if (!actionUrl.searchParams.has(k)) {
          actionUrl.searchParams.set(k, v);
        }
      });
      discovered.push({ uri: actionUrl.toString(), method: "GET", depth: 1 });
    }
  }

  return discovered;
}

export function parseRobotsPaths(robotsText: string, originUrl: URL): string[] {
  const paths: string[] = [];
  for (const line of robotsText.split(/\r?\n/)) {
    const match = line.match(/^(?:Allow|Disallow|Sitemap):\s*(\S+)/i);
    if (!match) continue;
    const val = match[1].trim();
    if (!val || val === "/" || val.includes("*")) continue;
    const resolved = resolveSameOrigin(val, originUrl);
    if (resolved) paths.push(resolved);
  }
  return paths;
}
