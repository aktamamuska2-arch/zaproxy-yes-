"use client";

import React, { useEffect, useState } from "react";
import { PauseCircle, Play, Plus, Trash2, XCircle } from "lucide-react";
import { BreakpointRule } from "@/lib/zap/types";
import { useZap } from "./ZapContext";

export function BreakpointsView() {
  const {
    breakEnabled,
    setBreakEnabled,
    breakpointRules,
    addBreakpointRule,
    toggleBreakpointRule,
    deleteBreakpointRule,
    pendingBreakpoint,
    submitBreakpointContinue,
    dropPendingBreakpoint,
  } = useZap();

  const [newName, setNewName] = useState("");
  const [newLocation, setNewLocation] = useState<BreakpointRule["location"]>("URL");
  const [newMatchType, setNewMatchType] =
    useState<BreakpointRule["matchType"]>("CONTAINS");
  const [newPattern, setNewPattern] = useState("");

  const [editUri, setEditUri] = useState("");
  const [editMethod, setEditMethod] = useState("GET");
  const [editHeaders, setEditHeaders] = useState("");
  const [editBody, setEditBody] = useState("");

  useEffect(() => {
    if (pendingBreakpoint) {
      setEditUri(pendingBreakpoint.uri);
      setEditMethod(pendingBreakpoint.method);
      setEditHeaders(
        pendingBreakpoint.requestHeaders
          .map((h) => `${h.name}: ${h.value}`)
          .join("\n")
      );
      setEditBody(pendingBreakpoint.requestBody);
    }
  }, [pendingBreakpoint]);

  const handleAddRule = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim() || !newPattern.trim()) return;
    addBreakpointRule({
      name: newName.trim(),
      enabled: true,
      location: newLocation,
      matchType: newMatchType,
      pattern: newPattern.trim(),
      direction: "REQUEST",
    });
    setNewName("");
    setNewPattern("");
  };

  const handleContinue = async () => {
    const parsedHeaders = editHeaders
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean)
      .map((l) => {
        const idx = l.indexOf(":");
        return idx > 0
          ? { name: l.slice(0, idx).trim(), value: l.slice(idx + 1).trim() }
          : { name: l, value: "" };
      });

    await submitBreakpointContinue({
      uri: editUri,
      method: editMethod,
      requestHeaders: parsedHeaders,
      requestBody: editBody,
    });
  };

  return (
    <div className="p-6 max-w-5xl mx-auto space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-xl font-bold text-slate-900 dark:text-slate-100">
            HTTP Breakpoints
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
            Pause and modify manual HTTP requests matching active breakpoint rules before they are dispatched.
          </p>
        </div>

        <button
          type="button"
          onClick={() => setBreakEnabled(!breakEnabled)}
          className={`inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold rounded-md border transition-colors cursor-pointer ${
            breakEnabled
              ? "border-red-300 bg-red-50 text-red-700 dark:border-red-800 dark:bg-red-950/60 dark:text-red-300"
              : "border-slate-300 bg-white text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
          }`}
        >
          <PauseCircle className="w-4 h-4" />
          {breakEnabled ? "Breakpoints Armed" : "Arm Breakpoints"}
        </button>
      </div>

      {/* Active Intercepted Request */}
      {pendingBreakpoint && (
        <div className="border border-amber-300 dark:border-amber-800 bg-amber-50/50 dark:bg-amber-950/20 rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div className="text-sm font-semibold text-amber-900 dark:text-amber-200">
              Breakpoint Hit: {pendingBreakpoint.ruleName}
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={dropPendingBreakpoint}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 cursor-pointer"
              >
                <XCircle className="w-3.5 h-3.5 text-red-600" />
                Drop Request
              </button>
              <button
                type="button"
                onClick={handleContinue}
                className="inline-flex items-center gap-1.5 px-4 py-1.5 text-xs font-semibold rounded bg-blue-600 text-white hover:bg-blue-700 cursor-pointer"
              >
                <Play className="w-3.5 h-3.5" />
                Submit & Continue
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <input
              type="text"
              value={editMethod}
              onChange={(e) => setEditMethod(e.target.value)}
              className="px-3 py-2 text-xs font-mono rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
            />
            <input
              type="text"
              value={editUri}
              onChange={(e) => setEditUri(e.target.value)}
              className="md:col-span-3 px-3 py-2 text-xs font-mono rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
            />
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-semibold mb-1 text-slate-700 dark:text-slate-300">
                Headers
              </label>
              <textarea
                rows={5}
                value={editHeaders}
                onChange={(e) => setEditHeaders(e.target.value)}
                className="w-full p-2.5 text-xs font-mono rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
              />
            </div>
            <div>
              <label className="block text-xs font-semibold mb-1 text-slate-700 dark:text-slate-300">
                Body
              </label>
              <textarea
                rows={5}
                value={editBody}
                onChange={(e) => setEditBody(e.target.value)}
                className="w-full p-2.5 text-xs font-mono rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
              />
            </div>
          </div>
        </div>
      )}

      {/* Add Breakpoint Rule */}
      <form
        onSubmit={handleAddRule}
        className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-4 grid grid-cols-1 md:grid-cols-5 gap-3 items-end"
      >
        <div>
          <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
            Rule Name
          </label>
          <input
            type="text"
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            placeholder="e.g. Match Search Query"
            className="w-full px-2.5 py-1.5 text-xs rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
          />
        </div>
        <div>
          <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
            Location
          </label>
          <select
            value={newLocation}
            onChange={(e) => setNewLocation(e.target.value as BreakpointRule["location"])}
            className="w-full px-2.5 py-1.5 text-xs rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
          >
            <option value="URL">URL</option>
            <option value="HEADER">Request Headers</option>
            <option value="BODY">Request Body</option>
          </select>
        </div>
        <div>
          <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
            Match Type
          </label>
          <select
            value={newMatchType}
            onChange={(e) => setNewMatchType(e.target.value as BreakpointRule["matchType"])}
            className="w-full px-2.5 py-1.5 text-xs rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
          >
            <option value="CONTAINS">Contains</option>
            <option value="REGEX">Regex</option>
            <option value="EQUALS">Equals</option>
          </select>
        </div>
        <div>
          <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
            Pattern
          </label>
          <input
            type="text"
            value={newPattern}
            onChange={(e) => setNewPattern(e.target.value)}
            placeholder="/search"
            className="w-full px-2.5 py-1.5 text-xs font-mono rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
          />
        </div>
        <button
          type="submit"
          className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded bg-blue-600 text-white hover:bg-blue-700 cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
          Add Breakpoint
        </button>
      </form>

      {/* Rules Table */}
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <table className="w-full text-xs">
          <thead className="bg-slate-50 dark:bg-slate-800/70 border-b border-slate-200 dark:border-slate-800">
            <tr>
              <th className="px-4 py-2.5 text-left font-semibold text-slate-600 dark:text-slate-300 w-20">
                Enabled
              </th>
              <th className="px-4 py-2.5 text-left font-semibold text-slate-600 dark:text-slate-300">
                Rule
              </th>
              <th className="px-4 py-2.5 text-left font-semibold text-slate-600 dark:text-slate-300">
                Location
              </th>
              <th className="px-4 py-2.5 text-left font-semibold text-slate-600 dark:text-slate-300">
                Match
              </th>
              <th className="px-4 py-2.5 text-left font-semibold text-slate-600 dark:text-slate-300">
                Pattern
              </th>
              <th className="px-4 py-2.5 text-right font-semibold text-slate-600 dark:text-slate-300 w-16">
                Action
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
            {breakpointRules.map((rule) => (
              <tr key={rule.id}>
                <td className="px-4 py-2.5">
                  <input
                    type="checkbox"
                    checked={rule.enabled}
                    onChange={() => toggleBreakpointRule(rule.id)}
                    className="rounded border-slate-300 cursor-pointer"
                  />
                </td>
                <td className="px-4 py-2.5 font-medium text-slate-900 dark:text-slate-100">
                  {rule.name}
                </td>
                <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400">
                  {rule.location}
                </td>
                <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400">
                  {rule.matchType}
                </td>
                <td className="px-4 py-2.5 font-mono text-slate-800 dark:text-slate-200">
                  {rule.pattern}
                </td>
                <td className="px-4 py-2.5 text-right">
                  <button
                    type="button"
                    onClick={() => deleteBreakpointRule(rule.id)}
                    className="p-1 text-slate-400 hover:text-red-600 cursor-pointer"
                    aria-label="Delete breakpoint rule"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
