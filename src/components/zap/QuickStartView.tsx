"use client";

import React, { useEffect, useState } from "react";
import {
  Play,
  Send,
  ShieldCheck,
  Search,
  Layers,
  AlertCircle,
  Loader2,
  ArrowRight,
  Square,
  SlidersHorizontal,
} from "lucide-react";
import { useZap } from "./ZapContext";

export function QuickStartView() {
  const {
    policies,
    isScanning,
    scanStatusText,
    scanError,
    crawlErrors,
    runAutomatedScan,
    cancelCurrentScan,
    setManualEditorOpen,
    setActiveTab,
    messages,
    alerts,
    discoveredParams,
    contextConfig,
    setContextConfig,
  } = useZap();

  const [targetUrl, setTargetUrl] = useState("/api/demo-target");
  const [policyId, setPolicyId] = useState(policies[0]?.id || "default-policy");
  const [scanMode, setScanMode] = useState<"automated" | "spider">("automated");
  const [showScopePanel, setShowScopePanel] = useState(false);

  useEffect(() => {
    if (typeof window !== "undefined") {
      setTargetUrl(`${window.location.origin}/api/demo-target`);
    }
  }, []);

  const handleStart = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetUrl.trim() || isScanning) return;
    await runAutomatedScan(targetUrl.trim(), policyId, scanMode === "automated");
  };

  const activeAlerts = alerts.filter((a) => a.confidence > 0);
  const highCount = activeAlerts.filter((a) => a.risk === 3).length;
  const medCount = activeAlerts.filter((a) => a.risk === 2).length;

  return (
    <div className="p-8 max-w-5xl mx-auto space-y-8">
      <div className="space-y-2">
        <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-50 text-balance">
          Automated Security Assessment
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400 max-w-2xl leading-relaxed">
          Crawl target endpoints with the DOM-aware Spider, run passive header and cookie checks on every HTTP response, and stream policy-driven active probes with server-enforced scope rules.
        </p>
      </div>

      <form
        onSubmit={handleStart}
        className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-6 space-y-6"
      >
        <div className="space-y-2">
          <label
            htmlFor="zap-target-url"
            className="block text-xs font-semibold text-slate-700 dark:text-slate-300"
          >
            Target URL to Assess
          </label>
          <div className="flex flex-col sm:flex-row gap-3">
            <input
              id="zap-target-url"
              type="url"
              required
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="https://example.com"
              className="flex-1 px-3.5 py-2.5 text-sm font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
            {isScanning ? (
              <button
                type="button"
                onClick={cancelCurrentScan}
                className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm font-semibold rounded-md bg-red-600 text-white hover:bg-red-700 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Square className="w-4 h-4" />
                Cancel Scan
              </button>
            ) : (
              <button
                type="submit"
                className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm font-semibold rounded-md bg-blue-600 text-white hover:bg-blue-700 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Play className="w-4 h-4" />
                Start Scan
              </button>
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-500 dark:text-slate-400 pt-1">
            <div className="flex flex-wrap items-center gap-3">
              <span>Quick target:</span>
              <button
                type="button"
                onClick={() => {
                  if (typeof window !== "undefined") {
                    setTargetUrl(`${window.location.origin}/api/demo-target`);
                  }
                }}
                className="font-mono text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
              >
                Built-in Sandbox Storefront (/api/demo-target)
              </button>
            </div>
            <button
              type="button"
              onClick={() => setShowScopePanel((v) => !v)}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
            >
              <SlidersHorizontal className="w-3.5 h-3.5" />
              {showScopePanel ? "Hide Context Scope" : "Configure Server Scope"}
            </button>
          </div>
        </div>

        {showScopePanel && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-3 border-t border-slate-100 dark:border-slate-800 text-xs">
            <div className="space-y-1.5">
              <label className="block font-semibold text-slate-700 dark:text-slate-300">
                Include Regexes (one per line, enforced on server)
              </label>
              <textarea
                rows={3}
                value={contextConfig.includeRegexes.join("\n")}
                onChange={(e) =>
                  setContextConfig((prev) => ({
                    ...prev,
                    includeRegexes: e.target.value
                      .split("\n")
                      .map((l) => l.trim())
                      .filter(Boolean),
                  }))
                }
                placeholder="Leave empty to allow any valid non-private target"
                className="w-full p-2 font-mono rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
              />
            </div>
            <div className="space-y-1.5">
              <label className="block font-semibold text-slate-700 dark:text-slate-300">
                Exclude Regexes (one per line, enforced on server)
              </label>
              <textarea
                rows={3}
                value={contextConfig.excludeRegexes.join("\n")}
                onChange={(e) =>
                  setContextConfig((prev) => ({
                    ...prev,
                    excludeRegexes: e.target.value
                      .split("\n")
                      .map((l) => l.trim())
                      .filter(Boolean),
                  }))
                }
                className="w-full p-2 font-mono rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
              />
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-2 border-t border-slate-100 dark:border-slate-800">
          <div className="space-y-2">
            <span className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
              Scan Mode
            </span>
            <div className="inline-flex p-1 rounded-md bg-slate-100 dark:bg-slate-800">
              <button
                type="button"
                onClick={() => setScanMode("automated")}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  scanMode === "automated"
                    ? "bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm"
                    : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
                }`}
              >
                Spider + Passive + Active Scan
              </button>
              <button
                type="button"
                onClick={() => setScanMode("spider")}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  scanMode === "spider"
                    ? "bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm"
                    : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"
                }`}
              >
                Spider + Passive Only
              </button>
            </div>
          </div>

          <div className="space-y-2">
            <label
              htmlFor="zap-policy-select"
              className="block text-xs font-semibold text-slate-700 dark:text-slate-300"
            >
              Active Scan Policy
            </label>
            <select
              id="zap-policy-select"
              value={policyId}
              onChange={(e) => setPolicyId(e.target.value)}
              disabled={scanMode === "spider"}
              className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 disabled:opacity-50"
            >
              {policies.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>
        </div>

        {(scanStatusText || scanError) && (
          <div
            className={`p-3 rounded-md border text-xs space-y-2 ${
              scanError
                ? "border-red-200 bg-red-50 text-red-800 dark:border-red-900 dark:bg-red-950/40 dark:text-red-300"
                : "border-blue-200 bg-blue-50 text-blue-800 dark:border-blue-900 dark:bg-blue-950/40 dark:text-blue-200"
            }`}
          >
            <div className="flex items-center justify-between gap-4">
              <div className="flex items-center gap-2">
                {scanError ? (
                  <AlertCircle className="w-4 h-4 shrink-0" />
                ) : isScanning ? (
                  <Loader2 className="w-4 h-4 animate-spin shrink-0" />
                ) : (
                  <ShieldCheck className="w-4 h-4 shrink-0" />
                )}
                <span>{scanError || scanStatusText}</span>
              </div>
              {!isScanning && !scanError && activeAlerts.length > 0 && (
                <button
                  type="button"
                  onClick={() => setActiveTab("alerts")}
                  className="inline-flex items-center gap-1 font-semibold hover:underline whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Inspect {activeAlerts.length} Alerts
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              )}
            </div>

            {crawlErrors.length > 0 && (
              <div className="pt-2 border-t border-blue-200/60 dark:border-blue-800/60 text-[11px] space-y-1">
                <div className="font-semibold">
                  Spider reported {crawlErrors.length} failed URL(s):
                </div>
                {crawlErrors.slice(0, 4).map((ce, i) => (
                  <div key={`${ce.uri}-${i}`} className="font-mono truncate">
                    {ce.method} {ce.uri} — {ce.reason}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </form>

      <div className="grid grid-cols-2 md:grid-cols-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg divide-y md:divide-y-0 md:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">HTTP Messages</div>
          <div className="mt-1 text-2xl font-display font-bold tabular-nums text-slate-900 dark:text-slate-50">
            {messages.length}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">High & Medium Alerts</div>
          <div className="mt-1 text-2xl font-display font-bold tabular-nums text-red-600 dark:text-red-400">
            {highCount + medCount}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Total Active Alerts</div>
          <div className="mt-1 text-2xl font-display font-bold tabular-nums text-slate-900 dark:text-slate-50">
            {activeAlerts.length}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Input Parameters</div>
          <div className="mt-1 text-2xl font-display font-bold tabular-nums text-slate-900 dark:text-slate-50">
            {discoveredParams.length}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              <Send className="w-4 h-4 text-blue-600 dark:text-blue-400" />
              Manual Request Editor
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              Craft raw HTTP requests with custom methods, headers, cookies, and JSON or form payloads, then inspect responses and passive findings.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setManualEditorOpen(true)}
            className="text-xs font-semibold text-blue-600 dark:text-blue-400 hover:underline text-left cursor-pointer"
          >
            Open Request Editor
          </button>
        </div>

        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              <Search className="w-4 h-4 text-blue-600 dark:text-blue-400" />
              HTTP History & Replay
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              Filter every spidered, scanned, and manual HTTP transaction by status code, method, or tag, and inspect headers, parameters, and hex dumps.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setActiveTab("history")}
            className="text-xs font-semibold text-blue-600 dark:text-blue-400 hover:underline text-left cursor-pointer"
          >
            View HTTP History
          </button>
        </div>

        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              <Layers className="w-4 h-4 text-blue-600 dark:text-blue-400" />
              Scan Policies & Rules
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              Tune active scanner alert thresholds and attack strengths per category, toggle passive rules, and configure regex auto-tagging.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setActiveTab("policies")}
            className="text-xs font-semibold text-blue-600 dark:text-blue-400 hover:underline text-left cursor-pointer"
          >
            Configure Policies
          </button>
        </div>
      </div>
    </div>
  );
}
