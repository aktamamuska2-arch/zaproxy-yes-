"use client";

import React, { useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Info,
  Loader2,
  Plus,
  ShieldAlert,
  Sparkles,
  Trash2,
  X,
} from "lucide-react";
import {
  CONFIDENCE_LABELS,
  ConfidenceLevel,
  RISK_LABELS,
  RiskLevel,
  ZapAlert,
} from "@/lib/zap/types";
import { useZap } from "./ZapContext";

interface AiAlertAnalysis {
  summary: string;
  impact: string;
  remediationSteps: string[];
  codeExample: string;
  verificationCheck: string;
}

function RiskIcon({ risk }: { risk: RiskLevel }) {
  if (risk === 3) {
    return <ShieldAlert className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0" />;
  }
  if (risk === 2) {
    return <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0" />;
  }
  if (risk === 1) {
    return <Info className="w-4 h-4 text-sky-600 dark:text-sky-400 shrink-0" />;
  }
  return <Info className="w-4 h-4 text-slate-400 shrink-0" />;
}

export function AlertsView() {
  const {
    alerts,
    selectedAlertId,
    setSelectedAlertId,
    selectedSiteFilter,
    updateAlert,
    addManualAlert,
    deleteAlert,
    setSelectedMessageId,
    setActiveTab,
    buildWorkbenchHeaders,
  } = useZap();

  const [riskFilter, setRiskFilter] = useState<string>("ALL");
  const [showAddModal, setShowAddModal] = useState(false);

  // Gemini AI explanation cache per alert ID
  const [aiAnalyses, setAiAnalyses] = useState<Record<string, AiAlertAnalysis>>({});
  const [aiLoadingId, setAiLoadingId] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const [newName, setNewName] = useState("");
  const [newRisk, setNewRisk] = useState<RiskLevel>(2);
  const [newConfidence, setNewConfidence] = useState<ConfidenceLevel>(4);
  const [newUri, setNewUri] = useState("https://example.com");
  const [newMethod, setNewMethod] = useState("GET");
  const [newParam, setNewParam] = useState("");
  const [newCwe, setNewCwe] = useState("79");
  const [newDescription, setNewDescription] = useState("");
  const [newSolution, setNewSolution] = useState("");

  const filteredAlerts = useMemo(() => {
    return alerts
      .filter((a) => {
        if (selectedSiteFilter && !a.uri.startsWith(selectedSiteFilter)) {
          return false;
        }
        if (riskFilter === "ACTIVE" && a.confidence === 0) return false;
        if (riskFilter !== "ALL" && riskFilter !== "ACTIVE" && a.risk !== Number(riskFilter)) {
          return false;
        }
        return true;
      })
      .sort((a, b) => b.risk - a.risk || a.name.localeCompare(b.name));
  }, [alerts, riskFilter, selectedSiteFilter]);

  const selectedAlert: ZapAlert | null = useMemo(
    () =>
      alerts.find((a) => a.id === selectedAlertId) ||
      filteredAlerts[0] ||
      null,
    [alerts, filteredAlerts, selectedAlertId]
  );

  const handleExplainAlert = async (alert: ZapAlert) => {
    setAiLoadingId(alert.id);
    setAiError(null);
    try {
      const res = await fetch("/api/zap/explain", {
        method: "POST",
        headers: buildWorkbenchHeaders(),
        body: JSON.stringify({ alert }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || "Unable to analyze alert.");
      }
      setAiAnalyses((prev) => ({
        ...prev,
        [alert.id]: data.analysis as AiAlertAnalysis,
      }));
    } catch (err) {
      setAiError(err instanceof Error ? err.message : "AI analysis failed.");
    } finally {
      setAiLoadingId(null);
    }
  };

  const handleCreateAlert = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim() || !newUri.trim()) return;
    addManualAlert({
      name: newName.trim(),
      risk: newRisk,
      confidence: newConfidence,
      uri: newUri.trim(),
      method: newMethod,
      param: newParam.trim(),
      description: newDescription.trim(),
      solution: newSolution.trim(),
      cweId: Number(newCwe) || 0,
    });
    setNewName("");
    setNewParam("");
    setNewDescription("");
    setNewSolution("");
    setShowAddModal(false);
  };

  const currentAi = selectedAlert ? aiAnalyses[selectedAlert.id] : undefined;

  return (
    <div className="flex flex-col h-full overflow-hidden">
      <div className="px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-wrap items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-2">
          <div className="inline-flex p-0.5 rounded bg-slate-100 dark:bg-slate-800">
            {[
              { id: "ALL", label: "All" },
              { id: "3", label: "High" },
              { id: "2", label: "Medium" },
              { id: "1", label: "Low" },
              { id: "0", label: "Info" },
            ].map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setRiskFilter(item.id)}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors cursor-pointer ${
                  riskFilter === item.id
                    ? "bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm"
                    : "text-slate-600 dark:text-slate-400"
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>
          <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400 ml-2">
            {filteredAlerts.length} findings
          </span>
        </div>

        <button
          type="button"
          onClick={() => {
            if (typeof window !== "undefined") {
              setNewUri(`${window.location.origin}/api/demo-target`);
            }
            setShowAddModal(true);
          }}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
          Add Alert
        </button>
      </div>

      {filteredAlerts.length === 0 ? (
        <div className="flex-1 flex flex-col items-center justify-center p-8 text-center space-y-2">
          <CheckCircle2 className="w-8 h-8 text-slate-400" />
          <div className="text-sm font-semibold text-slate-800 dark:text-slate-200">
            No alerts match the current filter
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md">
            Launch an Automated Scan or send requests through the Manual Request Editor to run passive and active security checks.
          </p>
        </div>
      ) : (
        <div className="flex-1 grid grid-cols-1 lg:grid-cols-12 min-h-0 overflow-hidden">
          <div className="lg:col-span-5 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800">
            {filteredAlerts.map((alert) => {
              const isSelected = selectedAlert?.id === alert.id;
              const isFp = alert.confidence === 0;
              return (
                <button
                  key={alert.id}
                  type="button"
                  onClick={() => {
                    setAiError(null);
                    setSelectedAlertId(alert.id);
                  }}
                  className={`w-full text-left px-4 py-3 transition-colors cursor-pointer ${
                    isSelected
                      ? "bg-blue-50 dark:bg-blue-950/50"
                      : "hover:bg-slate-50 dark:hover:bg-slate-800/40"
                  }`}
                >
                  <div className="flex items-start gap-2.5">
                    <RiskIcon risk={alert.risk} />
                    <div className="min-w-0 flex-1 space-y-1">
                      <div
                        className={`text-xs font-semibold truncate ${
                          isFp
                            ? "line-through text-slate-400"
                            : "text-slate-900 dark:text-slate-100"
                        }`}
                      >
                        {alert.name}
                      </div>
                      <div className="text-[11px] font-mono text-slate-600 dark:text-slate-400 truncate">
                        {alert.method} {alert.uri}
                      </div>
                      <div className="flex items-center gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                        <span>{RISK_LABELS[alert.risk]}</span>
                        <span aria-hidden="true">·</span>
                        <span>{CONFIDENCE_LABELS[alert.confidence]}</span>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono">{alert.source}</span>
                        {alert.param && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono">param={alert.param}</span>
                          </>
                        )}
                      </div>
                    </div>
                  </div>
                </button>
              );
            })}
          </div>

          <div className="lg:col-span-7 bg-slate-50/50 dark:bg-slate-950 overflow-y-auto p-6">
            {selectedAlert && (
              <div className="space-y-6 max-w-3xl">
                <div className="flex items-start justify-between gap-4">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                      <RiskIcon risk={selectedAlert.risk} />
                      <span className="font-semibold text-slate-700 dark:text-slate-300">
                        {RISK_LABELS[selectedAlert.risk]} Risk
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono">Rule {selectedAlert.pluginId}</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono">CWE-{selectedAlert.cweId}</span>
                      {selectedAlert.wascId > 0 && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono">WASC-{selectedAlert.wascId}</span>
                        </>
                      )}
                    </div>
                    <h2 className="font-display text-lg font-bold text-slate-900 dark:text-slate-100">
                      {selectedAlert.name}
                    </h2>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => handleExplainAlert(selectedAlert)}
                      disabled={aiLoadingId === selectedAlert.id}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-60 cursor-pointer whitespace-nowrap"
                    >
                      {aiLoadingId === selectedAlert.id ? (
                        <>
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          Analyzing...
                        </>
                      ) : (
                        <>
                          <Sparkles className="w-3.5 h-3.5" />
                          Explain & Fix with AI
                        </>
                      )}
                    </button>
                    {selectedAlert.historyId > 0 && (
                      <button
                        type="button"
                        onClick={() => {
                          setSelectedMessageId(selectedAlert.historyId);
                          setActiveTab("history");
                        }}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap"
                      >
                        HTTP Message
                        <ExternalLink className="w-3 h-3" />
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => deleteAlert(selectedAlert.id)}
                      className="p-1.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-500 hover:text-red-600 cursor-pointer"
                      title="Delete Alert"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>

                {aiError && (
                  <div className="p-3 rounded-md border border-red-200 bg-red-50 dark:border-red-900 dark:bg-red-950/40 text-xs text-red-700 dark:text-red-300">
                    {aiError}
                  </div>
                )}

                {currentAi && (
                  <div className="border border-blue-200 dark:border-blue-900 bg-white dark:bg-slate-900 rounded-lg p-5 space-y-4 text-xs">
                    <div className="flex items-center gap-2 font-semibold text-blue-700 dark:text-blue-400">
                      <Sparkles className="w-4 h-4" />
                      AI Remediation Guidance
                    </div>
                    <div className="space-y-1">
                      <div className="font-semibold text-slate-900 dark:text-slate-100">
                        Summary
                      </div>
                      <p className="text-slate-600 dark:text-slate-300 leading-relaxed">
                        {currentAi.summary}
                      </p>
                    </div>
                    <div className="space-y-1">
                      <div className="font-semibold text-slate-900 dark:text-slate-100">
                        Impact
                      </div>
                      <p className="text-slate-600 dark:text-slate-300 leading-relaxed">
                        {currentAi.impact}
                      </p>
                    </div>
                    {currentAi.remediationSteps?.length > 0 && (
                      <div className="space-y-1">
                        <div className="font-semibold text-slate-900 dark:text-slate-100">
                          Recommended Fixes
                        </div>
                        <ul className="list-disc pl-4 space-y-1 text-slate-600 dark:text-slate-300">
                          {currentAi.remediationSteps.map((step, i) => (
                            <li key={i}>{step}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {currentAi.codeExample && (
                      <div className="space-y-1">
                        <div className="font-semibold text-slate-900 dark:text-slate-100">
                          Reference Fix Pattern
                        </div>
                        <pre className="p-3 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 font-mono text-[11px] overflow-x-auto text-slate-800 dark:text-slate-200">
                          {currentAi.codeExample}
                        </pre>
                      </div>
                    )}
                    {currentAi.verificationCheck && (
                      <div className="space-y-1">
                        <div className="font-semibold text-slate-900 dark:text-slate-100">
                          Verification Check
                        </div>
                        <p className="text-slate-600 dark:text-slate-300">
                          {currentAi.verificationCheck}
                        </p>
                      </div>
                    )}
                  </div>
                )}

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
                  <div>
                    <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                      Risk Severity
                    </label>
                    <select
                      value={selectedAlert.risk}
                      onChange={(e) =>
                        updateAlert(selectedAlert.id, {
                          risk: Number(e.target.value) as RiskLevel,
                        })
                      }
                      className="w-full px-2.5 py-1.5 text-xs rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
                    >
                      <option value={3}>High</option>
                      <option value={2}>Medium</option>
                      <option value={1}>Low</option>
                      <option value={0}>Informational</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
                      Confidence / Triage
                    </label>
                    <select
                      value={selectedAlert.confidence}
                      onChange={(e) =>
                        updateAlert(selectedAlert.id, {
                          confidence: Number(e.target.value) as ConfidenceLevel,
                        })
                      }
                      className="w-full px-2.5 py-1.5 text-xs rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
                    >
                      <option value={0}>False Positive</option>
                      <option value={1}>Low</option>
                      <option value={2}>Medium</option>
                      <option value={3}>High</option>
                      <option value={4}>User Confirmed</option>
                    </select>
                  </div>
                </div>

                <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
                  <table className="w-full text-xs">
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                      <tr>
                        <td className="px-4 py-2.5 font-semibold text-slate-600 dark:text-slate-400 w-36">
                          URL
                        </td>
                        <td className="px-4 py-2.5 font-mono break-all text-slate-900 dark:text-slate-100">
                          {selectedAlert.method} {selectedAlert.uri}
                        </td>
                      </tr>
                      {selectedAlert.param && (
                        <tr>
                          <td className="px-4 py-2.5 font-semibold text-slate-600 dark:text-slate-400">
                            Parameter
                          </td>
                          <td className="px-4 py-2.5 font-mono text-slate-900 dark:text-slate-100">
                            {selectedAlert.param}
                          </td>
                        </tr>
                      )}
                      {selectedAlert.inputVector && (
                        <tr>
                          <td className="px-4 py-2.5 font-semibold text-slate-600 dark:text-slate-400">
                            Input Vector
                          </td>
                          <td className="px-4 py-2.5 font-mono text-slate-900 dark:text-slate-100">
                            {selectedAlert.inputVector}
                          </td>
                        </tr>
                      )}
                      {selectedAlert.attack && (
                        <tr>
                          <td className="px-4 py-2.5 font-semibold text-slate-600 dark:text-slate-400">
                            Attack Payload
                          </td>
                          <td className="px-4 py-2.5 font-mono text-red-700 dark:text-red-400 break-all">
                            {selectedAlert.attack}
                          </td>
                        </tr>
                      )}
                      {selectedAlert.evidence && (
                        <tr>
                          <td className="px-4 py-2.5 font-semibold text-slate-600 dark:text-slate-400">
                            Evidence
                          </td>
                          <td className="px-4 py-2.5 font-mono text-slate-800 dark:text-slate-200 break-all">
                            {selectedAlert.evidence}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>

                <div className="space-y-4 text-xs leading-relaxed">
                  <div>
                    <h3 className="font-semibold text-slate-900 dark:text-slate-100 mb-1">
                      Description
                    </h3>
                    <p className="text-slate-600 dark:text-slate-400">
                      {selectedAlert.description || "No description provided."}
                    </p>
                  </div>
                  {selectedAlert.otherInfo && (
                    <div>
                      <h3 className="font-semibold text-slate-900 dark:text-slate-100 mb-1">
                        Other Information
                      </h3>
                      <p className="text-slate-600 dark:text-slate-400">
                        {selectedAlert.otherInfo}
                      </p>
                    </div>
                  )}
                  <div>
                    <h3 className="font-semibold text-slate-900 dark:text-slate-100 mb-1">
                      Remediation Solution
                    </h3>
                    <p className="text-slate-600 dark:text-slate-400">
                      {selectedAlert.solution || "No solution provided."}
                    </p>
                  </div>
                  {selectedAlert.reference && (
                    <div>
                      <h3 className="font-semibold text-slate-900 dark:text-slate-100 mb-1">
                        Reference
                      </h3>
                      <p className="font-mono text-blue-600 dark:text-blue-400 break-all">
                        {selectedAlert.reference}
                      </p>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {showAddModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4">
          <div className="w-full max-w-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg shadow-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h2 className="font-display text-sm font-bold text-slate-900 dark:text-slate-100">
                Add Manual Security Alert
              </h2>
              <button
                type="button"
                onClick={() => setShowAddModal(false)}
                className="p-1 text-slate-400 hover:text-slate-700 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleCreateAlert} className="p-5 space-y-3 text-xs">
              <div>
                <label className="block font-semibold mb-1">Alert Name</label>
                <input
                  type="text"
                  required
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  placeholder="e.g. Broken Access Control on Admin API"
                  className="w-full px-3 py-2 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold mb-1">Risk</label>
                  <select
                    value={newRisk}
                    onChange={(e) => setNewRisk(Number(e.target.value) as RiskLevel)}
                    className="w-full px-2.5 py-2 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  >
                    <option value={3}>High</option>
                    <option value={2}>Medium</option>
                    <option value={1}>Low</option>
                    <option value={0}>Informational</option>
                  </select>
                </div>
                <div>
                  <label className="block font-semibold mb-1">Confidence</label>
                  <select
                    value={newConfidence}
                    onChange={(e) =>
                      setNewConfidence(Number(e.target.value) as ConfidenceLevel)
                    }
                    className="w-full px-2.5 py-2 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  >
                    <option value={4}>User Confirmed</option>
                    <option value={3}>High</option>
                    <option value={2}>Medium</option>
                    <option value={1}>Low</option>
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-4 gap-3">
                <div>
                  <label className="block font-semibold mb-1">Method</label>
                  <input
                    type="text"
                    value={newMethod}
                    onChange={(e) => setNewMethod(e.target.value)}
                    className="w-full px-2.5 py-2 font-mono rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                </div>
                <div className="col-span-3">
                  <label className="block font-semibold mb-1">URI</label>
                  <input
                    type="url"
                    required
                    value={newUri}
                    onChange={(e) => setNewUri(e.target.value)}
                    className="w-full px-2.5 py-2 font-mono rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold mb-1">Parameter</label>
                  <input
                    type="text"
                    value={newParam}
                    onChange={(e) => setNewParam(e.target.value)}
                    className="w-full px-2.5 py-2 font-mono rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                </div>
                <div>
                  <label className="block font-semibold mb-1">CWE ID</label>
                  <input
                    type="number"
                    value={newCwe}
                    onChange={(e) => setNewCwe(e.target.value)}
                    className="w-full px-2.5 py-2 font-mono rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                </div>
              </div>
              <div>
                <label className="block font-semibold mb-1">Description</label>
                <textarea
                  rows={2}
                  value={newDescription}
                  onChange={(e) => setNewDescription(e.target.value)}
                  className="w-full px-2.5 py-2 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
              <div>
                <label className="block font-semibold mb-1">Solution</label>
                <textarea
                  rows={2}
                  value={newSolution}
                  onChange={(e) => setNewSolution(e.target.value)}
                  className="w-full px-2.5 py-2 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowAddModal(false)}
                  className="px-4 py-2 rounded border border-slate-200 dark:border-slate-700 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 rounded bg-blue-600 text-white font-semibold hover:bg-blue-700 cursor-pointer"
                >
                  Save Alert
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
