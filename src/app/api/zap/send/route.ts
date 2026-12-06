import { NextRequest, NextResponse } from "next/server";
import { executeHttpMessage } from "@/lib/zap/server-http";
import { HttpHeaderEntry, HistoryType } from "@/lib/zap/types";

export async function POST(req: NextRequest) {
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
      requestHost: req.headers.get("host"),
    });

    return NextResponse.json({ message });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Failed to send HTTP request";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
