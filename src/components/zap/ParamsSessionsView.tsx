"use client";

import React from "react";
import { Check } from "lucide-react";
import { useZap } from "./ZapContext";

export function ParamsSessionsView() {
  const { discoveredParams, httpSessions, setActiveSession } = useZap();

  return (
    <div className="p-6 max-w-5xl mx-auto space-y-8">
      {/* Discovered Parameters */}
      <div className="space-y-3">
        <div>
          <h1 className="font-display text-xl font-bold text-slate-900 dark:text-slate-100">
            Parameters & HTTP Sessions
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
            Aggregated input parameters, Anti-CSRF tokens, and session cookies observed across captured HTTP traffic.
          </p>
        </div>

        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
          <div className="px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
              Discovered Site Parameters
            </span>
            <span className="text-xs font-mono tabular-nums text-slate-500">
              {discoveredParams.length} unique
            </span>
          </div>
          {discoveredParams.length === 0 ? (
            <div className="p-6 text-xs text-slate-500 dark:text-slate-400">
              No parameters discovered yet. Scan or browse a target to catalog URL, Form, JSON, and Cookie parameters.
            </div>
          ) : (
            <table className="w-full text-xs">
              <thead className="bg-slate-50 dark:bg-slate-800/70 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="px-4 py-2 text-left font-semibold text-slate-600 dark:text-slate-300">
                    Site
                  </th>
                  <th className="px-4 py-2 text-left font-semibold text-slate-600 dark:text-slate-300">
                    Type
                  </th>
                  <th className="px-4 py-2 text-left font-semibold text-slate-600 dark:text-slate-300">
                    Name
                  </th>
                  <th className="px-4 py-2 text-right font-semibold text-slate-600 dark:text-slate-300">
                    Used
                  </th>
                  <th className="px-4 py-2 text-left font-semibold text-slate-600 dark:text-slate-300">
                    Flags
                  </th>
                  <th className="px-4 py-2 text-left font-semibold text-slate-600 dark:text-slate-300">
                    Sample Values
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {discoveredParams.map((p) => (
                  <tr key={p.key}>
                    <td className="px-4 py-2 font-mono text-slate-600 dark:text-slate-400">
                      {p.site}
                    </td>
                    <td className="px-4 py-2 font-mono text-slate-700 dark:text-slate-300">
                      {p.type}
                    </td>
                    <td className="px-4 py-2 font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {p.name}
                    </td>
                    <td className="px-4 py-2 font-mono tabular-nums text-right">
                      {p.occurrences}
                    </td>
                    <td className="px-4 py-2 font-mono text-[11px] text-blue-600 dark:text-blue-400">
                      {p.flags.join(", ") || "—"}
                    </td>
                    <td className="px-4 py-2 font-mono text-slate-500 dark:text-slate-400 max-w-xs truncate">
                      {p.sampleValues.join(", ") || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* HTTP Sessions */}
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
            HTTP Sessions
          </span>
          <span className="text-xs font-mono tabular-nums text-slate-500">
            {httpSessions.length} sessions
          </span>
        </div>
        {httpSessions.length === 0 ? (
          <div className="p-6 text-xs text-slate-500 dark:text-slate-400">
            No session tokens captured yet. Requests returning Set-Cookie headers for configured session tokens appear here.
          </div>
        ) : (
          <table className="w-full text-xs">
            <thead className="bg-slate-50 dark:bg-slate-800/70 border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="px-4 py-2 text-left font-semibold text-slate-600 dark:text-slate-300">
                  Active
                </th>
                <th className="px-4 py-2 text-left font-semibold text-slate-600 dark:text-slate-300">
                  Site
                </th>
                <th className="px-4 py-2 text-left font-semibold text-slate-600 dark:text-slate-300">
                  Session Name
                </th>
                <th className="px-4 py-2 text-left font-semibold text-slate-600 dark:text-slate-300">
                  Token
                </th>
                <th className="px-4 py-2 text-left font-semibold text-slate-600 dark:text-slate-300">
                  Value
                </th>
                <th className="px-4 py-2 text-right font-semibold text-slate-600 dark:text-slate-300">
                  Messages
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {httpSessions.map((sess) => (
                <tr key={sess.id}>
                  <td className="px-4 py-2">
                    <button
                      type="button"
                      onClick={() => setActiveSession(sess.id)}
                      className={`inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] font-medium cursor-pointer ${
                        sess.active
                          ? "bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300"
                          : "border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400"
                      }`}
                    >
                      {sess.active && <Check className="w-3 h-3" />}
                      {sess.active ? "Active" : "Set Active"}
                    </button>
                  </td>
                  <td className="px-4 py-2 font-mono text-slate-600 dark:text-slate-400">
                    {sess.site}
                  </td>
                  <td className="px-4 py-2 font-medium text-slate-900 dark:text-slate-100">
                    {sess.name}
                  </td>
                  <td className="px-4 py-2 font-mono text-slate-700 dark:text-slate-300">
                    {sess.tokenName}
                  </td>
                  <td className="px-4 py-2 font-mono text-slate-500 max-w-xs truncate">
                    {sess.tokenValue}
                  </td>
                  <td className="px-4 py-2 font-mono tabular-nums text-right">
                    {sess.messagesMatched}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
