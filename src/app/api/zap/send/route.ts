import { NextRequest, NextResponse } from "next/server";
import { guardWorkbenchRequest } from "@/lib/zap/request-guard";
import { executeHttpMessage } from "@/lib/zap/server-http";
import { HttpHeaderEntry, HistoryType } from "@/lib/zap/types";

export async function POST(req: NextRequest) {
  const blocked = guardWorkbenchRequest(req, "send", 60, 60_000);
  if (blocked) return blocked;

  try {
    const body = await req.json();
    const uri = String(body.uri || "").trim();
    const method = String(body.method || "GET").toUpperCase();
    const requestHeaders = Array.isArray(body.requestHeaders)
      ? (body.requestHeaders as HttpHeaderEntry[])
      : undefined;
    const requestBody = typeof body.requestBody === "string" ? body.requestBody : "";
    const historyType = (body.historyType as HistoryType) || "MANUAL";
    const followRedirects = Boolean(body.followRedirects);
    const includeRegexes = Array.isArray(body.includeRegexes)
      ? (body.includeRegexes as string[])
      : undefined;
    const excludeRegexes = Array.isArray(body.excludeRegexes)
      ? (body.excludeRegexes as string[])
      : undefined;

    if (!uri) {
      return NextResponse.json({ error: "Target URI is required." }, { status: 400 });
    }

    const message = await executeHttpMessage({
      uri,
      method,
      requestHeaders,
      requestBody,
      historyType,
      followRedirects,
      requestHost: req.headers.get("x-forwarded-host") || req.headers.get("host"),
      includeRegexes,
      excludeRegexes,
      signal: req.signal,
    });

    return NextResponse.json({ message });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Failed to send HTTP request";
    const status = message.includes("SSRF") || message.includes("scope") || message.includes("allowlist") ? 403 : 500;
    return NextResponse.json({ error: message }, { status });
  }
}
