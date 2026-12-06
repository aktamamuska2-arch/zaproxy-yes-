"use client";

import React, { useMemo, useState } from "react";
import { Filter, Send, Search } from "lucide-react";
import { useZap } from "./ZapContext";
import { HttpInspector } from "./HttpInspector";

export function HistoryView() {
  const {
    messages,
    selectedMessageId,
    setSelectedMessageId,
    selectedSiteFilter,
    setManualEditorOpen,
  } = useZap();

  const [searchQuery, setSearchQuery] = useState("");
  const [methodFilter, setMethodFilter] = useState("ALL");
  const [statusFilter, setStatusFilter] = useState("ALL");

  const filteredMessages = useMemo(() => {
    return messages.filter((m) => {
      if (selectedSiteFilter && !m.uri.startsWith(selectedSiteFilter)) {
        return false;
      }
      if (methodFilter !== "ALL" && m.method !== methodFilter) {
        return false;
      }
      if (statusFilter === "2XX" && (m.statusCode < 200 || m.statusCode >= 300)) {
        return false;
      }
      if (statusFilter === "3XX" && (m.statusCode < 300 || m.statusCode >= 400)) {
        return false;
      }
      if (statusFilter === "4XX_5XX" && m.statusCode < 400) {
        return false;
      }
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        const matchUri = m.uri.toLowerCase().includes(q);
        const matchTag = m.tags.some((t) => t.toLowerCase().includes(q));
        const matchNote = m.note.toLowerCase().includes(q);
        if (!matchUri && !matchTag && !matchNote) return false;
      }
      return true;
    });
  }, [messages, methodFilter, searchQuery, selectedSiteFilter, statusFilter]);

  const selectedMessage = useMemo(
    () =>
      messages.find((m) => m.id === selectedMessageId) ||
      filteredMessages[0] ||
      null,
    [filteredMessages, messages, selectedMessageId]
  );

  if (messages.length === 0) {
    return (
      <div className="h-full flex flex-col items-center justify-center p-8 text-center space-y-3">
        <Search className="w-8 h-8 text-slate-400" />
        <div className="text-sm font-semibold text-slate-800 dark:text-slate-200">
          HTTP History is empty
        </div>
        <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md">
          Run an automated scan from Quick Start or send an HTTP request manually to capture and inspect traffic.
        </p>
        <button
          type="button"
          onClick={() => setManualEditorOpen(true)}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold rounded-md bg-blue-600 text-white hover:bg-blue-700 cursor-pointer"
        >
          <Send className="w-3.5 h-3.5" />
          Send Manual Request
        </button>
      </div>
    );
  }

  return (
    <div className="flex flex-col h-full overflow-hidden">
      {/* Filter Bar */}
      <div className="px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-wrap items-center gap-3 shrink-0">
        <div className="flex items-center gap-2 flex-1 min-w-[200px]">
          <Filter className="w-3.5 h-3.5 text-slate-400 shrink-0" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter URI, tags, or notes..."
            className="w-full max-w-sm px-2.5 py-1.5 text-xs rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
          />
        </div>

        <select
          value={methodFilter}
          onChange={(e) => setMethodFilter(e.target.value)}
          className="px-2.5 py-1.5 text-xs rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-700 dark:text-slate-200"
        >
          <option value="ALL">All Methods</option>
          <option value="GET">GET</option>
          <option value="POST">POST</option>
          <option value="PUT">PUT</option>
          <option value="DELETE">DELETE</option>
        </select>

        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="px-2.5 py-1.5 text-xs rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-700 dark:text-slate-200"
        >
          <option value="ALL">All Status Codes</option>
          <option value="2XX">2xx Success</option>
          <option value="3XX">3xx Redirect</option>
          <option value="4XX_5XX">4xx / 5xx Errors</option>
        </select>

        <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
          {filteredMessages.length} / {messages.length}
        </span>
      </div>

      {/* Top Table + Bottom Inspector Split */}
      <div className="flex-1 flex flex-col min-h-0 overflow-hidden">
        <div className="h-[44%] overflow-auto border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <table className="w-full text-xs border-collapse">
            <thead className="sticky top-0 bg-slate-50 dark:bg-slate-800/90 border-b border-slate-200 dark:border-slate-800 z-10">
              <tr>
                <th className="px-3 py-2 text-left font-semibold text-slate-600 dark:text-slate-300 w-14">
                  ID
                </th>
                <th className="px-3 py-2 text-left font-semibold text-slate-600 dark:text-slate-300 w-20">
                  Method
                </th>
                <th className="px-3 py-2 text-left font-semibold text-slate-600 dark:text-slate-300">
                  URL
                </th>
                <th className="px-3 py-2 text-left font-semibold text-slate-600 dark:text-slate-300 w-20">
                  Code
                </th>
                <th className="px-3 py-2 text-right font-semibold text-slate-600 dark:text-slate-300 w-20">
                  RTT
                </th>
                <th className="px-3 py-2 text-right font-semibold text-slate-600 dark:text-slate-300 w-24">
                  Bytes
                </th>
                <th className="px-3 py-2 text-left font-semibold text-slate-600 dark:text-slate-300 w-24">
                  Source
                </th>
                <th className="px-3 py-2 text-left font-semibold text-slate-600 dark:text-slate-300 w-36">
                  Tags
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {filteredMessages.map((msg) => {
                const isSelected = selectedMessage?.id === msg.id;
                const statusColor =
                  msg.statusCode >= 500
                    ? "text-red-600 dark:text-red-400"
                    : msg.statusCode >= 400
                    ? "text-amber-600 dark:text-amber-400"
                    : msg.statusCode >= 300
                    ? "text-sky-600 dark:text-sky-400"
                    : "text-emerald-700 dark:text-emerald-400";

                return (
                  <tr
                    key={msg.id}
                    onClick={() => setSelectedMessageId(msg.id)}
                    className={`cursor-pointer transition-colors ${
                      isSelected
                        ? "bg-blue-50 dark:bg-blue-950/50"
                        : "hover:bg-slate-50 dark:hover:bg-slate-800/40"
                    }`}
                  >
                    <td className="px-3 py-2 font-mono tabular-nums text-slate-500">
                      {msg.id}
                    </td>
                    <td className="px-3 py-2 font-mono font-semibold text-slate-800 dark:text-slate-200">
                      {msg.method}
                    </td>
                    <td className="px-3 py-2 font-mono text-slate-700 dark:text-slate-300 max-w-md truncate">
                      {msg.uri}
                    </td>
                    <td className={`px-3 py-2 font-mono tabular-nums font-semibold ${statusColor}`}>
                      {msg.statusCode}
                    </td>
                    <td className="px-3 py-2 font-mono tabular-nums text-right text-slate-600 dark:text-slate-400">
                      {msg.rttMs} ms
                    </td>
                    <td className="px-3 py-2 font-mono tabular-nums text-right text-slate-600 dark:text-slate-400">
                      {msg.sizeBytes}
                    </td>
                    <td className="px-3 py-2 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {msg.historyType}
                    </td>
                    <td className="px-3 py-2 font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate max-w-[140px]">
                      {msg.tags.join(", ") || "—"}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        <div className="flex-1 min-h-0 overflow-hidden">
          <HttpInspector message={selectedMessage} />
        </div>
      </div>
    </div>
  );
}
