"use client";

import React, { useEffect, useState } from "react";
import { Play, Loader2, Square, CheckCircle2 } from "lucide-react";
import { useZap } from "./ZapContext";

export function ActiveScanView() {
  const {
    policies,
    siteTree,
    activeScanJobs,
    isScanning,
    runActiveScanOnly,
    stopActiveScan,
    setActiveTab,
  } = useZap();

  const [targetUrl, setTargetUrl] = useState("http://127.0.0.1:3000/api/demo-target");
  const [policyId, setPolicyId] = useState(policies[0]?.id || "default-policy");

  useEffect(() => {
    if (siteTree.length > 0) {
      setTargetUrl(siteTree[0].fullUri);
    } else if (typeof window !== "undefined") {
      setTargetUrl(`${window.location.origin}/api/demo-target`);
    }
  }, [siteTree]);

  const handleRun = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetUrl.trim() || isScanning) return;
    await runActiveScanOnly(targetUrl.trim(), policyId);
  };

  return (
    <div className="p-6 max-w-5xl mx-auto space-y-6">
      <div>
        <h1 className="font-display text-xl font-bold text-slate-900 dark:text-slate-100">
          Active Scanner
        </h1>
        <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
          Execute active injection and vulnerability probes against discovered endpoints using a configured Scan Policy.
        </p>
      </div>

      {/* Scan Launcher */}
      <form
        onSubmit={handleRun}
        className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-5 grid grid-cols-1 md:grid-cols-12 gap-3 items-end"
      >
        <div className="md:col-span-6">
          <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
            Target Scope / Base URL
          </label>
          <input
            type="url"
            required
            value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
          />
        </div>
        <div className="md:col-span-4">
          <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
            Scan Policy
          </label>
          <select
            value={policyId}
            onChange={(e) => setPolicyId(e.target.value)}
            className="w-full px-3 py-2 text-xs rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
          >
            {policies.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </div>
        <div className="md:col-span-2">
          <button
            type="submit"
            disabled={isScanning}
            className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-semibold rounded bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-60 cursor-pointer"
          >
            {isScanning ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Play className="w-3.5 h-3.5" />
            )}
            Start Scan
          </button>
        </div>
      </form>

      {/* Scan Jobs & Plugin Progress */}
      {activeScanJobs.length === 0 ? (
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-8 text-center text-xs text-slate-500 dark:text-slate-400">
          No active scans have been executed in this session yet. Start a scan above or run an Automated Scan from Quick Start.
        </div>
      ) : (
        <div className="space-y-6">
          {activeScanJobs.map((job) => (
            <div
              key={job.id}
              className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden"
            >
              <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    {job.status === "RUNNING" ? (
                      <Loader2 className="w-4 h-4 text-blue-600 animate-spin" />
                    ) : (
                      <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                    )}
                    <span className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
                      {job.targetUrl}
                    </span>
                  </div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">
                    Policy: {job.policyName} · Requests:{" "}
                    <span className="font-mono tabular-nums">{job.requestsSent}</span> · Alerts:{" "}
                    <span className="font-mono tabular-nums">{job.alertsRaised}</span>
                  </div>
                </div>

                <div className="flex items-center gap-3">
                  {job.status === "RUNNING" ? (
                    <button
                      type="button"
                      onClick={() => stopActiveScan(job.id)}
                      className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium rounded border border-red-200 text-red-700 hover:bg-red-50 cursor-pointer"
                    >
                      <Square className="w-3 h-3" />
                      Stop
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={() => setActiveTab("alerts")}
                      className="text-xs font-semibold text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
                    >
                      View Alerts
                    </button>
                  )}
                </div>
              </div>

              {/* Plugin Progress Breakdown */}
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead className="bg-slate-50 dark:bg-slate-800/60 border-b border-slate-200 dark:border-slate-800">
                    <tr>
                      <th className="px-4 py-2 text-left font-semibold text-slate-600 dark:text-slate-300">
                        Scanner Plugin
                      </th>
                      <th className="px-4 py-2 text-left font-semibold text-slate-600 dark:text-slate-300">
                        Category
                      </th>
                      <th className="px-4 py-2 text-left font-semibold text-slate-600 dark:text-slate-300">
                        Status
                      </th>
                      <th className="px-4 py-2 text-right font-semibold text-slate-600 dark:text-slate-300">
                        Requests
                      </th>
                      <th className="px-4 py-2 text-right font-semibold text-slate-600 dark:text-slate-300">
                        Alerts
                      </th>
                      <th className="px-4 py-2 text-right font-semibold text-slate-600 dark:text-slate-300">
                        Elapsed
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {job.pluginProgress.map((pl) => (
                      <tr key={pl.pluginId}>
                        <td className="px-4 py-2 font-medium text-slate-900 dark:text-slate-100">
                          {pl.name}
                        </td>
                        <td className="px-4 py-2 text-slate-600 dark:text-slate-400">
                          {pl.category}
                        </td>
                        <td className="px-4 py-2 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                          {pl.status}
                        </td>
                        <td className="px-4 py-2 font-mono tabular-nums text-right">
                          {pl.requests}
                        </td>
                        <td className="px-4 py-2 font-mono tabular-nums text-right font-semibold text-red-600 dark:text-red-400">
                          {pl.alerts}
                        </td>
                        <td className="px-4 py-2 font-mono tabular-nums text-right text-slate-500">
                          {pl.durationMs} ms
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
