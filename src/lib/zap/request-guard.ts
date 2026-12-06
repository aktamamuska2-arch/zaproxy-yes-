import crypto from "node:crypto";
import { NextRequest, NextResponse } from "next/server";
import { checkRateLimit } from "./rate-limit";

function timingSafeMatch(provided: string, expected: string): boolean {
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function getClientIp(req: NextRequest): string {
  const fwd = req.headers.get("x-forwarded-for");
  if (fwd) {
    return fwd.split(",")[0].trim();
  }
  return req.headers.get("x-real-ip") || "unknown";
}

export function guardWorkbenchRequest(
  req: NextRequest,
  bucketName: string,
  maxRequests = 30,
  windowMs = 60_000
): NextResponse | null {
  // 1. Same-origin check when Origin header is present
  const origin = req.headers.get("origin");
  const expectedHost = (
    req.headers.get("x-forwarded-host") ||
    req.headers.get("host") ||
    ""
  ).toLowerCase();

  if (origin && expectedHost) {
    try {
      const originHost = new URL(origin).host.toLowerCase();
      if (
        originHost !== expectedHost &&
        !expectedHost.startsWith("localhost:") &&
        !expectedHost.startsWith("127.0.0.1:") &&
        !originHost.startsWith("127.0.0.1:")
      ) {
        return NextResponse.json(
          { error: "Cross-origin request rejected." },
          { status: 403 }
        );
      }
    } catch {
      return NextResponse.json({ error: "Invalid Origin header." }, { status: 403 });
    }
  }

  // 2. Explicit operator authorization consent gate
  const consent = req.headers.get("x-workbench-consent");
  if (consent !== "authorized") {
    return NextResponse.json(
      {
        error:
          "Authorization consent confirmation is required before running requests or scans.",
      },
      { status: 403 }
    );
  }

  // 3. Optional server passcode enforcement (when WORKBENCH_ACCESS_KEY is configured)
  const configuredKey = (process.env.WORKBENCH_ACCESS_KEY || "").trim();
  if (configuredKey) {
    const authHeader = req.headers.get("authorization") || "";
    const bearerToken = authHeader.toLowerCase().startsWith("bearer ")
      ? authHeader.slice(7).trim()
      : "";
    const providedKey =
      bearerToken || (req.headers.get("x-workbench-key") || "").trim();

    if (!providedKey || !timingSafeMatch(providedKey, configuredKey)) {
      return NextResponse.json(
        { error: "Valid operator access key is required." },
        { status: 401 }
      );
    }
  }

  // 4. Sliding-window rate limiting
  const clientKey = `${bucketName}:${getClientIp(req)}`;
  const rate = checkRateLimit(clientKey, maxRequests, windowMs);
  if (!rate.allowed) {
    return NextResponse.json(
      {
        error: `Rate limit exceeded. Retry after ${rate.retryAfterSec}s.`,
      },
      {
        status: 429,
        headers: { "Retry-After": String(rate.retryAfterSec) },
      }
    );
  }

  return null;
}
