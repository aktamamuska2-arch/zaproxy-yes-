"use client";

import React, { useMemo, useState } from "react";
import { Download, X } from "lucide-react";
import {
  generateZapHtmlReport,
  generateZapMarkdownReport,
  generateZapXmlReport,
} from "@/lib/zap/report-generator";
import { useZap } from "./ZapContext";

type ReportFormat = "html" | "xml" | "markdown" | "json";

export function ReportExportModal() {
  const { reportModalOpen, setReportModalOpen, alerts, siteTree } = useZap();
  const [format, setFormat] = useState<ReportFormat>("html");

  const primarySite = siteTree[0]?.fullUri || "http://127.0.0.1:3000";

  const content = useMemo(() => {
    if (format === "xml") return generateZapXmlReport(primarySite, alerts);
    if (format === "markdown") return generateZapMarkdownReport(primarySite, alerts);
    if (format === "json") {
      return JSON.stringify(
        {
          site: primarySite,
          generatedAt: new Date().toISOString(),
          alerts: alerts.filter((a) => a.confidence > 0),
        },
        null,
        2
      );
    }
    return generateZapHtmlReport(primarySite, alerts);
  }, [alerts, format, primarySite]);

  if (!reportModalOpen) return null;

  const handleDownload = () => {
    const ext = format === "markdown" ? "md" : format;
    const mime =
      format === "html"
        ? "text/html"
        : format === "xml"
        ? "application/xml"
        : format === "json"
        ? "application/json"
        : "text/markdown";

    const blob = new Blob([content], { type: `${mime};charset=utf-8` });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `zap-security-report.${ext}`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4">
      <div className="w-full max-w-3xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg shadow-xl overflow-hidden flex flex-col max-h-[85vh]">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <h2 className="font-display text-sm font-bold text-slate-900 dark:text-slate-100">
            Generate Security Report
          </h2>
          <button
            type="button"
            onClick={() => setReportModalOpen(false)}
            className="p-1 text-slate-400 hover:text-slate-700 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4 overflow-hidden flex flex-col flex-1">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="inline-flex p-1 rounded bg-slate-100 dark:bg-slate-800">
              {(["html", "xml", "markdown", "json"] as ReportFormat[]).map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setFormat(f)}
                  className={`px-3 py-1 text-xs font-medium rounded uppercase transition-colors cursor-pointer ${
                    format === f
                      ? "bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm"
                      : "text-slate-600 dark:text-slate-400"
                  }`}
                >
                  {f}
                </button>
              ))}
            </div>

            <div className="text-xs text-slate-500 dark:text-slate-400 font-mono">
              {alerts.filter((a) => a.confidence > 0).length} active findings
            </div>
          </div>

          <pre className="flex-1 overflow-auto p-3 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 font-mono text-[11px] text-slate-800 dark:text-slate-200 whitespace-pre-wrap">
            {content}
          </pre>

          <div className="flex justify-end gap-2 pt-2 border-t border-slate-200 dark:border-slate-800">
            <button
              type="button"
              onClick={() => setReportModalOpen(false)}
              className="px-4 py-2 text-xs font-medium rounded border border-slate-200 dark:border-slate-700 cursor-pointer"
            >
              Close
            </button>
            <button
              type="button"
              onClick={handleDownload}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded bg-blue-600 text-white hover:bg-blue-700 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Download Report
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
