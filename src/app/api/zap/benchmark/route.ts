import crypto from "node:crypto";
import { NextRequest, NextResponse } from "next/server";
import {
  BENCHMARK_CORPUS,
  classifyOutcome,
  computeBenchmarkScorecard,
} from "@/lib/zap/benchmark";
import { executeActiveScanEngine } from "@/lib/zap/engine/runner";
import { runPassiveScanOnMessage } from "@/lib/zap/passive-scanner";
import {
  DEFAULT_PASSIVE_RULES,
  DEFAULT_SCAN_POLICIES,
} from "@/lib/zap/policies";
import { guardWorkbenchRequest } from "@/lib/zap/request-guard";
import { executeHttpMessage } from "@/lib/zap/server-http";
import { BenchmarkCaseOutcome, HttpMessageRecord } from "@/lib/zap/types";

export async function POST(req: NextRequest) {
  const blocked = guardWorkbenchRequest(req, "benchmark", 10, 60_000);
  if (blocked) return blocked;

  const correlationId = `bench-${crypto.randomUUID().slice(0, 8)}`;
  const localPort = process.env.PORT || "3000";
  const baseOrigin = `http://127.0.0.1:${localPort}`;
  const defaultPolicy = DEFAULT_SCAN_POLICIES[0];
  const reqHost = `127.0.0.1:${localPort}`;

  const outcomes: BenchmarkCaseOutcome[] = [];

  try {
    for (const bench of BENCHMARK_CORPUS) {
      if (req.signal.aborted) break;
      const targetUri = `${baseOrigin}${bench.pathWithQuery}`;
      const caseStart = Date.now();

      if (bench.mode === "PASSIVE") {
        const raw = await executeHttpMessage({
          uri: targetUri,
          method: "GET",
          historyType: "SCANNER",
          requestHost: reqHost,
          signal: req.signal,
        });
        const fullMsg: HttpMessageRecord = { ...raw, id: 1 };
        const passiveAlerts = runPassiveScanOnMessage(
          fullMsg,
          DEFAULT_PASSIVE_RULES,
          ["csrf_token"]
        );
        const match = passiveAlerts.find((a) => a.pluginId === bench.pluginId);
        const detected = Boolean(match);
        outcomes.push({
          id: bench.id,
          title: bench.title,
          cweId: bench.cweId,
          category: bench.category,
          expectedVulnerable: bench.expectedVulnerable,
          detected,
          classification: classifyOutcome(bench.expectedVulnerable, detected),
          matchedRule: match?.name,
          verificationStatus: match?.verificationStatus,
          requestsUsed: 1,
          durationMs: Math.max(1, Date.now() - caseStart),
        });
      } else {
        const singleRulePolicy = {
          ...defaultPolicy,
          rules: defaultPolicy.rules.map((r) => ({
            ...r,
            threshold: r.id === bench.pluginId ? ("MEDIUM" as const) : ("OFF" as const),
          })),
        };
        const result = await executeActiveScanEngine({
          policy: singleRulePolicy,
          targets: [{ uri: targetUri, method: "GET" }],
          requestHost: reqHost,
          correlationId: `${correlationId}-${bench.id}`,
          signal: req.signal,
        });
        const match = result.alerts.find((a) => a.pluginId === bench.pluginId);
        const detected = Boolean(match);
        outcomes.push({
          id: bench.id,
          title: bench.title,
          cweId: bench.cweId,
          category: bench.category,
          expectedVulnerable: bench.expectedVulnerable,
          detected,
          classification: classifyOutcome(bench.expectedVulnerable, detected),
          matchedRule: match?.name,
          verificationStatus: match?.verificationStatus,
          requestsUsed: result.requestsSent + 1,
          durationMs: Math.max(1, Date.now() - caseStart),
        });
      }
    }

    const scorecard = computeBenchmarkScorecard(outcomes, correlationId);
    return NextResponse.json({ scorecard });
  } catch (err) {
    return NextResponse.json(
      {
        error:
          err instanceof Error ? err.message : "Failed to run benchmark suite",
      },
      { status: 500 }
    );
  }
}
