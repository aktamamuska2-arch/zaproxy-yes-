import { NextRequest, NextResponse } from "next/server";
import { guardWorkbenchRequest } from "@/lib/zap/request-guard";
import { executeHttpMessage } from "@/lib/zap/server-http";
import {
  CrawlItem,
  extractHtmlCrawlTargets,
  parseRobotsPaths,
  SpiderErrorEntry,
} from "@/lib/zap/spider-parser";
import { matchesScopeRegexes } from "@/lib/zap/ssrf";
import { HttpMessageRecord } from "@/lib/zap/types";

export async function POST(req: NextRequest) {
  const blocked = guardWorkbenchRequest(req, "spider", 12, 60_000);
  if (blocked) return blocked;

  let body: Record<string, unknown>;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  const targetUrl = String(body.targetUrl || "").trim();
  const maxPages = Math.min(Math.max(1, Number(body.maxPages) || 35), 80);
  const maxDepth = Math.min(Math.max(1, Number(body.maxDepth) || 3), 5);
  const includeRegexes = Array.isArray(body.includeRegexes)
    ? (body.includeRegexes as string[])
    : undefined;
  const excludeRegexes = Array.isArray(body.excludeRegexes)
    ? (body.excludeRegexes as string[])
    : undefined;
  const useStream =
    Boolean(body.stream) ||
    (req.headers.get("accept") || "").includes("text/event-stream");

  if (!targetUrl) {
    return NextResponse.json({ error: "Target URL is required." }, { status: 400 });
  }

  let seed: URL;
  try {
    seed = new URL(targetUrl);
  } catch {
    return NextResponse.json({ error: "Invalid Target URL." }, { status: 400 });
  }

  const reqHost = req.headers.get("x-forwarded-host") || req.headers.get("host");

  const runCrawl = async (
    emit?: (event: string, payload: unknown) => void
  ) => {
    const queue: CrawlItem[] = [{ uri: seed.toString(), method: "GET", depth: 0 }];
    const visited = new Set<string>();
    const messages: Omit<HttpMessageRecord, "id">[] = [];
    const errors: SpiderErrorEntry[] = [];

    // Probe robots.txt once if in scope
    const robotsUrl = `${seed.origin}/robots.txt`;
    if (matchesScopeRegexes(robotsUrl, includeRegexes, excludeRegexes)) {
      try {
        const robotsMsg = await executeHttpMessage({
          uri: robotsUrl,
          method: "GET",
          historyType: "SPIDER",
          followRedirects: false,
          requestHost: reqHost,
          includeRegexes,
          excludeRegexes,
          signal: req.signal,
        });
        if (robotsMsg.statusCode === 200) {
          for (const discoveredPath of parseRobotsPaths(robotsMsg.responseBody, seed)) {
            queue.push({ uri: discoveredPath, method: "GET", depth: 1 });
          }
        }
      } catch {
        // Optional robots.txt discovery is non-fatal
      }
    }

    while (queue.length > 0 && messages.length < maxPages) {
      if (req.signal.aborted) break;

      const next = queue.shift()!;
      const key = `${next.method}:${next.uri}:${next.body || ""}`;
      if (visited.has(key)) continue;
      visited.add(key);

      if (!matchesScopeRegexes(next.uri, includeRegexes, excludeRegexes)) {
        continue;
      }

      try {
        const headers = [
          { name: "User-Agent", value: "AppSec-Workbench-Spider/1.0" },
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
          followRedirects: true,
          requestHost: reqHost,
          includeRegexes,
          excludeRegexes,
          signal: req.signal,
        });

        messages.push(msg);
        emit?.("message", { message: msg, count: messages.length });

        if (next.depth < maxDepth && msg.contentType.toLowerCase().includes("text/html")) {
          const children = extractHtmlCrawlTargets(msg.responseBody, msg.uri);
          for (const child of children) {
            const childKey = `${child.method}:${child.uri}:${child.body || ""}`;
            if (!visited.has(childKey)) {
              queue.push({ ...child, depth: next.depth + 1 });
            }
          }
        }
      } catch (err) {
        const reason = err instanceof Error ? err.message : "Crawl request failed";
        const errEntry = { uri: next.uri, method: next.method, reason };
        errors.push(errEntry);
        emit?.("crawl_error", errEntry);
        if (messages.length === 0 && errors.length === 1 && (reason.includes("SSRF") || reason.includes("scope") || reason.includes("allowlist"))) {
          throw err;
        }
      }
    }

    return {
      targetUrl: seed.toString(),
      pagesCrawled: messages.length,
      messages,
      errors,
    };
  };

  if (!useStream) {
    try {
      const result = await runCrawl();
      return NextResponse.json(result);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Spider execution failed";
      const status = message.includes("SSRF") || message.includes("scope") || message.includes("allowlist") ? 403 : 500;
      return NextResponse.json({ error: message }, { status });
    }
  }

  const encoder = new TextEncoder();
  const stream = new ReadableStream({
    async start(controller) {
      const sendEvent = (event: string, data: unknown) => {
        if (req.signal.aborted) return;
        controller.enqueue(
          encoder.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`)
        );
      };

      try {
        const summary = await runCrawl(sendEvent);
        sendEvent("done", {
          targetUrl: summary.targetUrl,
          pagesCrawled: summary.pagesCrawled,
          errorCount: summary.errors.length,
        });
      } catch (err) {
        sendEvent("fatal", {
          error: err instanceof Error ? err.message : "Spider failed",
        });
      } finally {
        controller.close();
      }
    },
  });

  return new NextResponse(stream, {
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
    },
  });
}
