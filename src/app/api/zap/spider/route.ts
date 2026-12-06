import { NextRequest, NextResponse } from "next/server";
import { executeHttpMessage } from "@/lib/zap/server-http";
import { HttpMessageRecord } from "@/lib/zap/types";

interface CrawlItem {
  uri: string;
  method: string;
  body?: string;
  contentType?: string;
  depth: number;
}

function extractLinksAndForms(html: string, baseUrl: string): CrawlItem[] {
  const discovered: CrawlItem[] = [];
  const base = new URL(baseUrl);

  // Extract <a href="...">
  const hrefRegex = /<a\b[^>]*\bhref\s*=\s*["']([^"'#]+)["']/gi;
  let match: RegExpExecArray | null;
  while ((match = hrefRegex.exec(html)) !== null) {
    try {
      const resolved = new URL(match[1], base);
      if (resolved.origin === base.origin) {
        discovered.push({ uri: resolved.toString(), method: "GET", depth: 1 });
      }
    } catch {
      // ignore invalid url
    }
  }

  // Extract <form method="..." action="...">...</form>
  const formRegex = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  while ((match = formRegex.exec(html)) !== null) {
    const attrs = match[1] || "";
    const inner = match[2] || "";
    const actionMatch = attrs.match(/\baction\s*=\s*["']([^"']*)["']/i);
    const methodMatch = attrs.match(/\bmethod\s*=\s*["']([^"']*)["']/i);
    const formMethod = (methodMatch?.[1] || "GET").toUpperCase();
    const rawAction = actionMatch?.[1] || baseUrl;

    try {
      const resolved = new URL(rawAction, base);
      if (resolved.origin !== base.origin) continue;

      const inputParams = new URLSearchParams();
      const inputRegex = /<input\b([^>]*)>/gi;
      let inputMatch: RegExpExecArray | null;
      while ((inputMatch = inputRegex.exec(inner)) !== null) {
        const iAttrs = inputMatch[1] || "";
        const nameM = iAttrs.match(/\bname\s*=\s*["']([^"']+)["']/i);
        const valM = iAttrs.match(/\bvalue\s*=\s*["']([^"']*)["']/i);
        if (nameM?.[1]) {
          inputParams.set(nameM[1], valM?.[1] || "test");
        }
      }

      if (formMethod === "POST") {
        discovered.push({
          uri: resolved.toString(),
          method: "POST",
          body: inputParams.toString(),
          contentType: "application/x-www-form-urlencoded",
          depth: 1,
        });
      } else {
        inputParams.forEach((v, k) => {
          if (!resolved.searchParams.has(k)) {
            resolved.searchParams.set(k, v);
          }
        });
        discovered.push({ uri: resolved.toString(), method: "GET", depth: 1 });
      }
    } catch {
      // ignore invalid form action
    }
  }

  return discovered;
}

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const targetUrl = String(body.targetUrl || "").trim();
    const maxPages = Math.min(Number(body.maxPages) || 20, 40);
    const maxDepth = Math.min(Number(body.maxDepth) || 3, 5);

    if (!targetUrl) {
      return NextResponse.json({ error: "Target URL is required." }, { status: 400 });
    }

    const seed = new URL(targetUrl);
    const queue: CrawlItem[] = [{ uri: seed.toString(), method: "GET", depth: 0 }];
    const visited = new Set<string>();
    const messages: Omit<HttpMessageRecord, "id">[] = [];
    const reqHost = req.headers.get("host");

    while (queue.length > 0 && messages.length < maxPages) {
      const next = queue.shift()!;
      const key = `${next.method}:${next.uri}:${next.body || ""}`;
      if (visited.has(key)) continue;
      visited.add(key);

      try {
        const headers = [
          { name: "User-Agent", value: "ZAP-Spider/2.16.0" },
          { name: "Accept", value: "text/html,application/json,*/*" },
        ];
        if (next.contentType) {
          headers.push({ name: "Content-Type", value: next.contentType });
        }

        const msg = await executeHttpMessage({
          uri: next.uri,
          method: next.method,
          requestHeaders: headers,
          requestBody: next.body,
          historyType: "SPIDER",
          followRedirects: false,
          requestHost: reqHost,
        });
        messages.push(msg);

        if (next.depth < maxDepth && msg.contentType.toLowerCase().includes("text/html")) {
          const children = extractLinksAndForms(msg.responseBody, msg.uri);
          for (const child of children) {
            const childKey = `${child.method}:${child.uri}:${child.body || ""}`;
            if (!visited.has(childKey)) {
              queue.push({ ...child, depth: next.depth + 1 });
            }
          }
        }
      } catch {
        // Continue spidering remaining URLs if one request fails
      }
    }

    return NextResponse.json({
      targetUrl: seed.toString(),
      pagesCrawled: messages.length,
      messages,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Spider execution failed";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
