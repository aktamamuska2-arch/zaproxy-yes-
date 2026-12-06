import crypto from "node:crypto";
import { computeBaselineStats } from "./differential";
import { deduplicateAndGroupAlerts, ENGINE_VERSION } from "./evidence";
import {
  ACTIVE_PLUGINS,
  PluginTargetContext,
  PluginTargetInput,
} from "./plugin-sdk";
import { AdaptiveHostScheduler } from "./scheduler";
import { extractParamsFromMessage } from "../passive-scanner";
import { executeHttpMessage } from "../server-http";
import {
  HttpHeaderEntry,
  HttpMessageRecord,
  ScanPolicy,
  ScanTelemetry,
  ZapAlert,
} from "../types";

export type HttpTransportFn = (options: {
  uri: string;
  method: string;
  requestHeaders?: HttpHeaderEntry[];
  requestBody?: string;
  historyType?: "SCANNER" | "SPIDER" | "MANUAL";
  followRedirects?: boolean;
  requestHost?: string | null;
  includeRegexes?: string[];
  excludeRegexes?: string[];
  signal?: AbortSignal;
}) => Promise<Omit<HttpMessageRecord, "id">>;

export interface EngineExecutionOptions {
  policy: ScanPolicy;
  targets: PluginTargetInput[];
  requestHost?: string | null;
  includeRegexes?: string[];
  excludeRegexes?: string[];
  authHeader?: string;
  authCheckUrl?: string;
  authLoggedInPattern?: string;
  seed?: number;
  correlationId?: string;
  signal?: AbortSignal;
  transport?: HttpTransportFn;
  emit?: (event: string, data: unknown) => void;
}

export interface EnginePluginStat {
  pluginId: number;
  name: string;
  category: string;
  status: "COMPLETED" | "STOPPED";
  requests: number;
  alerts: number;
  durationMs: number;
}

export interface EngineExecutionResult {
  correlationId: string;
  seed: number;
  engineVersion: string;
  requestsSent: number;
  alertsRaised: number;
  messages: Omit<HttpMessageRecord, "id">[];
  alerts: Omit<ZapAlert, "historyId">[];
  pluginStats: EnginePluginStat[];
  errors: { uri: string; rule: string; reason: string }[];
  telemetry: ScanTelemetry;
  authVerified?: boolean;
}

export async function executeActiveScanEngine(
  options: EngineExecutionOptions
): Promise<EngineExecutionResult> {
  const correlationId =
    options.correlationId || `scan-${crypto.randomUUID().slice(0, 8)}`;
  const seed = options.seed ?? 42;
  const transport = options.transport || executeHttpMessage;
  const scheduler = new AdaptiveHostScheduler(4);
  const runStart = Date.now();

  let networkMs = 0;
  let parsingMs = 0;
  let analysisMs = 0;
  let authVerified: boolean | undefined = undefined;

  const extraAuthHeaders: HttpHeaderEntry[] = [];
  if (options.authHeader && options.authHeader.trim()) {
    const idx = options.authHeader.indexOf(":");
    if (idx > 0) {
      extraAuthHeaders.push({
        name: options.authHeader.slice(0, idx).trim(),
        value: options.authHeader.slice(idx + 1).trim(),
      });
    }
  }

  // Optional session liveness / auth check before active scanning
  if (options.authCheckUrl && options.authCheckUrl.trim()) {
    try {
      const checkMsg = await transport({
        uri: options.authCheckUrl.trim(),
        method: "GET",
        requestHeaders: extraAuthHeaders.length > 0 ? extraAuthHeaders : undefined,
        historyType: "SCANNER",
        requestHost: options.requestHost,
        includeRegexes: options.includeRegexes,
        excludeRegexes: options.excludeRegexes,
        signal: options.signal,
      });
      if (options.authLoggedInPattern) {
        authVerified = new RegExp(options.authLoggedInPattern, "i").test(
          checkMsg.responseBody
        );
      } else {
        authVerified = checkMsg.statusCode >= 200 && checkMsg.statusCode < 400;
      }
      options.emit?.("auth_check", {
        url: options.authCheckUrl.trim(),
        verified: authVerified,
      });
    } catch {
      authVerified = false;
      options.emit?.("auth_check", {
        url: options.authCheckUrl.trim(),
        verified: false,
      });
    }
  }

  const enabledRules = options.policy.rules.filter((r) => r.threshold !== "OFF");

  const uniqueTargets = new Map<string, PluginTargetInput>();
  for (const t of options.targets.slice(0, 40)) {
    try {
      const u = new URL(t.uri);
      const key = `${t.method.toUpperCase()}:${u.origin}${u.pathname}:${Array.from(u.searchParams.keys()).join(",")}`;
      if (!uniqueTargets.has(key)) {
        uniqueTargets.set(key, t);
      }
    } catch {
      // skip invalid URLs
    }
  }

  const probeMessages: Omit<HttpMessageRecord, "id">[] = [];
  const rawAlerts: Omit<ZapAlert, "historyId">[] = [];
  const scanErrors: { uri: string; rule: string; reason: string }[] = [];
  const pluginStats: EnginePluginStat[] = [];

  const sendTracked = async (
    ruleName: string | null,
    opts: {
      uri: string;
      method: string;
      requestHeaders?: HttpHeaderEntry[];
      requestBody?: string;
      followRedirects?: boolean;
    }
  ): Promise<Omit<HttpMessageRecord, "id">> => {
    const mergedHeaders = [
      ...(opts.requestHeaders || [
        { name: "User-Agent", value: "AppSec-Workbench/2.0" },
        { name: "Accept", value: "text/html,application/json,*/*;q=0.8" },
      ]),
      ...extraAuthHeaders,
    ];

    const exec = async () => {
      const t0 = Date.now();
      const res = await scheduler.schedule(
        opts.uri,
        () =>
          transport({
            ...opts,
            requestHeaders: mergedHeaders,
            historyType: "SCANNER",
            requestHost: options.requestHost,
            includeRegexes: options.includeRegexes,
            excludeRegexes: options.excludeRegexes,
            signal: options.signal,
          }),
        options.signal
      );
      networkMs += Date.now() - t0;
      return res;
    };

    let msg = await exec();
    const obs = scheduler.observeResponse(msg);
    if (obs.shouldRetry && !options.signal?.aborted) {
      msg = await exec();
      scheduler.observeResponse(msg);
    }

    if (ruleName) {
      probeMessages.push(msg);
      options.emit?.("message", { message: msg, rule: ruleName });
    }
    return msg;
  };

  // Build baseline stats and parsed target contexts
  const targetContexts = new Map<string, PluginTargetContext>();
  for (const [key, target] of uniqueTargets.entries()) {
    if (options.signal?.aborted) break;
    try {
      const baseSample1 = await sendTracked(null, {
        uri: target.uri,
        method: target.method,
        requestHeaders:
          target.method.toUpperCase() === "POST"
            ? [{ name: "Content-Type", value: "application/x-www-form-urlencoded" }]
            : undefined,
        requestBody: target.requestBody,
      });

      const parseStart = Date.now();
      const parsedUrl = new URL(target.uri);
      const queryParams = Array.from(parsedUrl.searchParams.keys());
      const formParams =
        target.method.toUpperCase() === "POST" && target.requestBody
          ? Array.from(new URLSearchParams(target.requestBody).keys())
          : [];
      const extracted = extractParamsFromMessage(
        target.uri,
        target.requestHeaders || [],
        target.requestBody || ""
      );
      const jsonParams = extracted
        .filter((p) => p.type === "JSON")
        .map((p) => p.name);
      const baseline = computeBaselineStats([baseSample1]);
      parsingMs += Date.now() - parseStart;

      targetContexts.set(key, {
        target,
        parsedUrl,
        queryParams,
        formParams,
        jsonParams,
        baseline,
      });
    } catch (err) {
      const reason = err instanceof Error ? err.message : "Baseline failed";
      scanErrors.push({ uri: target.uri, rule: "Baseline", reason });
      if (
        reason.includes("SSRF") ||
        reason.includes("scope") ||
        reason.includes("allowlist")
      ) {
        throw err;
      }
    }
  }

  for (let rIdx = 0; rIdx < enabledRules.length; rIdx++) {
    const rule = enabledRules[rIdx];
    if (options.signal?.aborted) break;

    const plugin = ACTIVE_PLUGINS.find((p) => p.id === rule.id);
    const ruleStart = Date.now();
    let ruleRequests = 0;
    let ruleAlerts = 0;

    options.emit?.("plugin_start", {
      pluginId: rule.id,
      name: rule.name,
      index: rIdx,
      total: enabledRules.length,
    });

    if (plugin) {
      for (const ctx of targetContexts.values()) {
        if (options.signal?.aborted) break;
        if (!plugin.applies(ctx)) continue;

        try {
          const analysisStart = Date.now();
          const findings = await plugin.run({
            ...ctx,
            ruleConfig: rule,
            signal: options.signal,
            sendProbe: async (probeOpts) => {
              ruleRequests += 1;
              return sendTracked(rule.name, probeOpts);
            },
          });
          analysisMs += Math.max(0, Date.now() - analysisStart);

          for (const finding of findings) {
            rawAlerts.push(finding);
            ruleAlerts += 1;
            options.emit?.("alert", { alert: finding });
          }
        } catch (err) {
          scanErrors.push({
            uri: ctx.target.uri,
            rule: rule.name,
            reason: err instanceof Error ? err.message : "Probe error",
          });
        }
      }
    }

    const stat: EnginePluginStat = {
      pluginId: rule.id,
      name: rule.name,
      category: rule.category,
      status: options.signal?.aborted ? "STOPPED" : "COMPLETED",
      requests: ruleRequests,
      alerts: ruleAlerts,
      durationMs: Math.max(10, Date.now() - ruleStart),
    };
    pluginStats.push(stat);
    options.emit?.("plugin_done", stat);
  }

  const dedupedAlerts = deduplicateAndGroupAlerts(rawAlerts);
  const totalElapsedMs = Math.max(1, Date.now() - runStart);
  const schedulerMetrics = scheduler.getMetrics();
  const telemetry: ScanTelemetry = {
    correlationId,
    seed,
    engineVersion: ENGINE_VERSION,
    networkMs,
    parsingMs,
    analysisMs: Math.max(0, analysisMs - networkMs),
    requestsPerSec: Number(
      ((probeMessages.length / totalElapsedMs) * 1000).toFixed(2)
    ),
    throttledCount: schedulerMetrics.throttledCount,
    wafDetected: schedulerMetrics.wafDetected,
    errorCount: scanErrors.length,
  };

  return {
    correlationId,
    seed,
    engineVersion: ENGINE_VERSION,
    requestsSent: probeMessages.length,
    alertsRaised: dedupedAlerts.length,
    messages: probeMessages,
    alerts: dedupedAlerts,
    pluginStats,
    errors: scanErrors,
    telemetry,
    authVerified,
  };
}
