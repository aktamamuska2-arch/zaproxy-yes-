"use client";

import React, { useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  Folder,
  Globe,
  FileCode2,
  Target,
  Trash2,
  Send,
  Sun,
  Moon,
  PauseCircle,
  PlayCircle,
  AlertTriangle,
  ShieldAlert,
  Info,
} from "lucide-react";
import { SiteTreeNode } from "@/lib/zap/types";
import { useZap } from "./ZapContext";

function TreeNodeItem({
  node,
  depth,
}: {
  node: SiteTreeNode;
  depth: number;
}) {
  const [expanded, setExpanded] = useState(depth < 2);
  const {
    selectedSiteFilter,
    setSelectedSiteFilter,
    setActiveTab,
    setSelectedMessageId,
    toggleHostScope,
    runActiveScanOnly,
    policies,
  } = useZap();

  const hasChildren = node.children.length > 0;
  const isSelected = selectedSiteFilter === node.fullUri;
  const totalAlerts =
    node.alertCounts[3] +
    node.alertCounts[2] +
    node.alertCounts[1] +
    node.alertCounts[0];

  const handleSelect = () => {
    setSelectedSiteFilter(isSelected ? null : node.fullUri);
    if (node.isLeaf && node.historyIds.length > 0) {
      setSelectedMessageId(node.historyIds[0]);
      setActiveTab("history");
    }
  };

  return (
    <div>
      <div
        className={`group flex items-center gap-1.5 py-1.5 pr-2 rounded text-xs transition-colors cursor-pointer ${
          isSelected
            ? "bg-blue-50 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300 font-medium"
            : "text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/60"
        }`}
        style={{ paddingLeft: `${depth * 12 + 8}px` }}
        onClick={handleSelect}
      >
        {hasChildren ? (
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              setExpanded((v) => !v);
            }}
            className="p-0.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 shrink-0"
            aria-label={expanded ? "Collapse node" : "Expand node"}
          >
            {expanded ? (
              <ChevronDown className="w-3.5 h-3.5" />
            ) : (
              <ChevronRight className="w-3.5 h-3.5" />
            )}
          </button>
        ) : (
          <span className="w-4 shrink-0" />
        )}

        {node.isHost ? (
          <Globe className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400 shrink-0" />
        ) : node.isLeaf ? (
          <FileCode2 className="w-3.5 h-3.5 text-slate-400 shrink-0" />
        ) : (
          <Folder className="w-3.5 h-3.5 text-amber-500 shrink-0" />
        )}

        <span className="truncate font-mono text-[11px] flex-1" title={node.name}>
          {node.name}
        </span>

        {totalAlerts > 0 && (
          <span className="font-mono tabular-nums text-[10px] text-slate-500 dark:text-slate-400 shrink-0">
            {node.alertCounts[3] > 0 && (
              <span className="text-red-600 dark:text-red-400 mr-1">
                H:{node.alertCounts[3]}
              </span>
            )}
            {node.alertCounts[2] > 0 && (
              <span className="text-amber-600 dark:text-amber-400">
                M:{node.alertCounts[2]}
              </span>
            )}
          </span>
        )}

        {node.isHost && (
          <div className="hidden group-hover:flex items-center gap-1 shrink-0">
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                toggleHostScope(node.id);
              }}
              title={node.inScope ? "Exclude from Scope" : "Include in Scope"}
              className={`p-0.5 rounded ${
                node.inScope
                  ? "text-emerald-600 dark:text-emerald-400"
                  : "text-slate-400"
              }`}
            >
              <Target className="w-3 h-3" />
            </button>
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                runActiveScanOnly(node.fullUri, policies[0].id);
              }}
              title="Active Scan Site"
              className="p-0.5 text-slate-500 hover:text-blue-600 dark:hover:text-blue-400"
            >
              <PlayCircle className="w-3 h-3" />
            </button>
          </div>
        )}
      </div>

      {hasChildren && expanded && (
        <div>
          {node.children.map((child) => (
            <TreeNodeItem key={child.id} node={child} depth={depth + 1} />
          ))}
        </div>
      )}
    </div>
  );
}

export function SitesSidebar() {
  const {
    siteTree,
    alerts,
    messages,
    selectedSiteFilter,
    setSelectedSiteFilter,
    setManualEditorOpen,
    purgeSession,
    darkMode,
    toggleDarkMode,
    breakEnabled,
    setBreakEnabled,
    setActiveTab,
  } = useZap();

  const counts = alerts.reduce(
    (acc, a) => {
      if (a.confidence > 0) acc[a.risk] += 1;
      return acc;
    },
    { 3: 0, 2: 0, 1: 0, 0: 0 }
  );

  return (
    <aside className="w-72 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col shrink-0 h-full overflow-hidden">
      {/* Workspace controls */}
      <div className="p-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
        <button
          type="button"
          onClick={() => setManualEditorOpen(true)}
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Send className="w-3.5 h-3.5" />
          Manual Request
        </button>

        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={() => setBreakEnabled(!breakEnabled)}
            title={breakEnabled ? "Disable Global Breakpoint" : "Enable Global Breakpoint"}
            className={`p-1.5 rounded border text-xs transition-colors cursor-pointer ${
              breakEnabled
                ? "border-red-300 bg-red-50 text-red-700 dark:border-red-800 dark:bg-red-950/60 dark:text-red-300"
                : "border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800"
            }`}
            aria-label="Toggle global breakpoint"
          >
            <PauseCircle className="w-3.5 h-3.5" />
          </button>

          <button
            type="button"
            onClick={toggleDarkMode}
            title={darkMode ? "Switch to Light Mode" : "Switch to Dark Mode"}
            className="p-1.5 rounded border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer"
            aria-label="Toggle color theme"
          >
            {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
          </button>

          <button
            type="button"
            onClick={purgeSession}
            title="New Session (Clear History & Alerts)"
            className="p-1.5 rounded border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:text-red-600 dark:hover:text-red-400 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer"
            aria-label="Clear session"
          >
            <Trash2 className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Sites Tree header */}
      <div className="px-3 py-2 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
        <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">
          Sites Tree
        </span>
        {selectedSiteFilter && (
          <button
            type="button"
            onClick={() => setSelectedSiteFilter(null)}
            className="text-[11px] text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
          >
            Clear filter
          </button>
        )}
      </div>

      {/* Tree nodes */}
      <div className="flex-1 overflow-y-auto p-2">
        {siteTree.length === 0 ? (
          <div className="p-4 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            No sites captured yet. Run a Spider or Automated Scan from Quick Start, or send a Manual Request to populate the site hierarchy.
          </div>
        ) : (
          <div className="space-y-0.5">
            {siteTree.map((root) => (
              <TreeNodeItem key={root.id} node={root} depth={0} />
            ))}
          </div>
        )}
      </div>

      {/* Alert Summary Footer inside sidebar */}
      <div className="border-t border-slate-200 dark:border-slate-800 p-3 bg-slate-50/70 dark:bg-slate-900/70">
        <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400 mb-2">
          <span>Session Findings</span>
          <span className="font-mono tabular-nums">{messages.length} requests</span>
        </div>
        <div className="grid grid-cols-2 gap-x-3 gap-y-1.5 text-xs">
          <button
            type="button"
            onClick={() => setActiveTab("alerts")}
            className="flex items-center justify-between py-1 text-left hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
          >
            <span className="inline-flex items-center gap-1.5 text-red-700 dark:text-red-400 font-medium">
              <ShieldAlert className="w-3.5 h-3.5" />
              High
            </span>
            <span className="font-mono tabular-nums font-semibold">{counts[3]}</span>
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("alerts")}
            className="flex items-center justify-between py-1 text-left hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
          >
            <span className="inline-flex items-center gap-1.5 text-amber-700 dark:text-amber-400 font-medium">
              <AlertTriangle className="w-3.5 h-3.5" />
              Medium
            </span>
            <span className="font-mono tabular-nums font-semibold">{counts[2]}</span>
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("alerts")}
            className="flex items-center justify-between py-1 text-left hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
          >
            <span className="inline-flex items-center gap-1.5 text-sky-700 dark:text-sky-400 font-medium">
              <Info className="w-3.5 h-3.5" />
              Low
            </span>
            <span className="font-mono tabular-nums font-semibold">{counts[1]}</span>
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("alerts")}
            className="flex items-center justify-between py-1 text-left hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
          >
            <span className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-400 font-medium">
              <Info className="w-3.5 h-3.5" />
              Info
            </span>
            <span className="font-mono tabular-nums font-semibold">{counts[0]}</span>
          </button>
        </div>
      </div>
    </aside>
  );
}
