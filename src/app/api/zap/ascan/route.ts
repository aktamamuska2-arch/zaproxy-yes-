import crypto from "node:crypto";
import { NextRequest, NextResponse } from "next/server";
import { PluginTargetInput } from "@/lib/zap/engine/plugin-sdk";
import { executeActiveScanEngine } from "@/lib/zap/engine/runner";
import { guardWorkbenchRequest } from "@/lib/zap/request-guard";
import { saveScanRun } from "@/lib/zap/run-store";
import { ScanPolicy } from "@/lib/zap/types";

export async function POST(req: NextRequest) {
  const blocked = guardWorkbenchRequest(req, "ascan", 8, 60_000);
  if (blocked) return blocked;

  let body: Record<string, unknown>;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  const policy = body.policy as ScanPolicy;
  const targets = (Array.isArray(body.targets) ? body.targets : []) as PluginTargetInput[];
  const includeRegexes = Array.isArray(body.includeRegexes)
    ? (body.includeRegexes as string[])
    : undefined;
  const excludeRegexes = Array.isArray(body.excludeRegexes)
    ? (body.excludeRegexes as string[])
    : undefined;
  const authHeader = typeof body.authHeader === "string" ? body.authHeader : undefined;
  const authCheckUrl =
    typeof body.authCheckUrl === "string" ? body.authCheckUrl : undefined;
  const authLoggedInPattern =
    typeof body.authLoggedInPattern === "string"
      ? body.authLoggedInPattern
      : undefined;
  const seed = typeof body.seed === "number" ? body.seed : 42;
  const useStream =
    Boolean(body.stream) ||
    (req.headers.get("accept") || "").includes("text/event-stream");
  const reqHost = req.headers.get("x-forwarded-host") || req.headers.get("host");

  if (!policy || !Array.isArray(policy.rules)) {
    return NextResponse.json({ error: "Scan policy is required." }, { status: 400 });
  }
  if (targets.length === 0) {
    return NextResponse.json(
      { error: "No target URLs provided for active scan." },
      { status: 400 }
    );
  }

  const runId = `run-${Date.now().toString(36)}-${crypto.randomUUID().slice(0, 4)}`;
  const primaryTarget = targets[0]?.uri || "unknown-target";

  if (!useStream) {
    try {
      const result = await executeActiveScanEngine({
        policy,
        targets,
        requestHost: reqHost,
        includeRegexes,
        excludeRegexes,
        authHeader,
        authCheckUrl,
        authLoggedInPattern,
        seed,
        signal: req.signal,
      });

      await saveScanRun({
        runId,
        correlationId: result.correlationId,
        targetUrl: primaryTarget,
        policyId: policy.id,
        policyName: policy.name,
        createdAt: new Date().toISOString(),
        engineVersion: result.engineVersion,
        seed: result.seed,
        requestsSent: result.requestsSent,
        durationMs:
          result.telemetry.networkMs +
          result.telemetry.parsingMs +
          result.telemetry.analysisMs,
        telemetry: result.telemetry,
        alerts: result.alerts,
      });

      return NextResponse.json({ ...result, runId });
    } catch (err) {
      const message = err instanceof Error ? err.message : "Active scan failed";
      const status =
        message.includes("SSRF") ||
        message.includes("scope") ||
        message.includes("allowlist")
          ? 403
          : 500;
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
        const result = await executeActiveScanEngine({
          policy,
          targets,
          requestHost: reqHost,
          includeRegexes,
          excludeRegexes,
          authHeader,
          authCheckUrl,
          authLoggedInPattern,
          seed,
          signal: req.signal,
          emit: sendEvent,
        });

        await saveScanRun({
          runId,
          correlationId: result.correlationId,
          targetUrl: primaryTarget,
          policyId: policy.id,
          policyName: policy.name,
          createdAt: new Date().toISOString(),
          engineVersion: result.engineVersion,
          seed: result.seed,
          requestsSent: result.requestsSent,
          durationMs:
            result.telemetry.networkMs +
            result.telemetry.parsingMs +
            result.telemetry.analysisMs,
          telemetry: result.telemetry,
          alerts: result.alerts,
        });

        sendEvent("done", {
          runId,
          correlationId: result.correlationId,
          requestsSent: result.requestsSent,
          alertsRaised: result.alertsRaised,
          pluginStats: result.pluginStats,
          errorCount: result.errors.length,
          telemetry: result.telemetry,
          authVerified: result.authVerified,
        });
      } catch (err) {
        sendEvent("fatal", {
          error: err instanceof Error ? err.message : "Active scan failed",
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
