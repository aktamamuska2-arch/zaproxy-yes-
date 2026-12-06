"use client";

import React from "react";
import { Download } from "lucide-react";
import { useZap, WorkbenchTab } from "./ZapContext";

const NAV_ITEMS: { id: WorkbenchTab; label: string }[] = [
  { id: "quickstart", label: "Quick Start" },
  { id: "history", label: "History" },
  { id: "alerts", label: "Alerts" },
  { id: "ascan", label: "Active Scan" },
  { id: "policies", label: "Policies" },
  { id: "breakpoints", label: "Breakpoints" },
  { id: "params", label: "Params & Sessions" },
];

export function TopBar() {
  const { activeTab, setActiveTab, setReportModalOpen } = useZap();

  return (
    <header className="h-14 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-6 flex items-center justify-between gap-8 shrink-0">
      <button
        type="button"
        onClick={() => setActiveTab("quickstart")}
        className="font-display text-base font-bold tracking-tight text-slate-900 dark:text-slate-50 whitespace-nowrap shrink-0 cursor-pointer"
      >
        AppSec Workbench
      </button>

      <nav className="flex items-center gap-6 overflow-x-auto no-scrollbar">
        {NAV_ITEMS.map((item) => {
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setActiveTab(item.id)}
              className={`relative py-4 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                isActive
                  ? "text-blue-600 dark:text-blue-400"
                  : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100"
              }`}
            >
              {item.label}
              {isActive && (
                <span className="absolute bottom-0 left-0 right-0 h-0.5 bg-blue-600 dark:bg-blue-400" />
              )}
            </button>
          );
        })}
      </nav>

      <div className="flex items-center shrink-0">
        <button
          type="button"
          onClick={() => setReportModalOpen(true)}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold rounded-md bg-blue-600 text-white hover:bg-blue-700 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Download className="w-3.5 h-3.5" />
          Export Report
        </button>
      </div>
    </header>
  );
}
