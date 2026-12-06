"use client";

import React, { useState } from "react";
import { Plus } from "lucide-react";
import {
  AutoTagRule,
  PolicyStrength,
  PolicyThreshold,
  RISK_LABELS,
} from "@/lib/zap/types";
import { useZap } from "./ZapContext";

export function PoliciesView() {
  const {
    policies,
    updatePolicyRule,
    passiveRules,
    togglePassiveRule,
    autoTagRules,
    toggleAutoTagRule,
    addAutoTagRule,
  } = useZap();

  const [selectedPolicyId, setSelectedPolicyId] = useState(policies[0]?.id || "default-policy");
  const [section, setSection] = useState<"active" | "passive" | "autotag">("active");

  const [tagName, setTagName] = useState("");
  const [tagRegex, setTagRegex] = useState("");
  const [tagLocation, setTagLocation] =
    useState<AutoTagRule["location"]>("RESPONSE_BODY");

  const currentPolicy =
    policies.find((p) => p.id === selectedPolicyId) || policies[0];

  const handleAddTagRule = (e: React.FormEvent) => {
    e.preventDefault();
    if (!tagName.trim() || !tagRegex.trim()) return;
    addAutoTagRule({
      name: tagName.trim(),
      regex: tagRegex.trim(),
      location: tagLocation,
      enabled: true,
    });
    setTagName("");
    setTagRegex("");
  };

  return (
    <div className="p-6 max-w-5xl mx-auto space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-xl font-bold text-slate-900 dark:text-slate-100">
            Scan Policies & Rules
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
            Configure Active Scan thresholds and strengths, toggle Passive Scan analyzers, and manage Regex Auto-Tagging rules.
          </p>
        </div>

        <div className="inline-flex p-1 rounded-md bg-slate-100 dark:bg-slate-800">
          {[
            { id: "active", label: "Active Scan Policies" },
            { id: "passive", label: "Passive Scan Rules" },
            { id: "autotag", label: "Auto-Tag Regex" },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setSection(tab.id as "active" | "passive" | "autotag")}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer ${
                section === tab.id
                  ? "bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm"
                  : "text-slate-600 dark:text-slate-400"
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {section === "active" && currentPolicy && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-4">
            <div className="space-y-0.5">
              <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {currentPolicy.name}
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                {currentPolicy.description}
              </div>
            </div>
            <select
              value={currentPolicy.id}
              onChange={(e) => setSelectedPolicyId(e.target.value)}
              className="px-3 py-1.5 text-xs rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
            >
              {policies.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>

          <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
            <table className="w-full text-xs">
              <thead className="bg-slate-50 dark:bg-slate-800/70 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="px-4 py-2.5 text-left font-semibold text-slate-600 dark:text-slate-300">
                    Rule Name
                  </th>
                  <th className="px-4 py-2.5 text-left font-semibold text-slate-600 dark:text-slate-300">
                    Category
                  </th>
                  <th className="px-4 py-2.5 text-left font-semibold text-slate-600 dark:text-slate-300">
                    CWE
                  </th>
                  <th className="px-4 py-2.5 text-left font-semibold text-slate-600 dark:text-slate-300">
                    Threshold
                  </th>
                  <th className="px-4 py-2.5 text-left font-semibold text-slate-600 dark:text-slate-300">
                    Strength
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {currentPolicy.rules.map((rule) => (
                  <tr key={rule.id}>
                    <td className="px-4 py-3">
                      <div className="font-medium text-slate-900 dark:text-slate-100">
                        {rule.name}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        {rule.description}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {rule.category}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-500 whitespace-nowrap">
                      CWE-{rule.cweId}
                    </td>
                    <td className="px-4 py-3">
                      <select
                        value={rule.threshold}
                        onChange={(e) =>
                          updatePolicyRule(currentPolicy.id, rule.id, {
                            threshold: e.target.value as PolicyThreshold,
                          })
                        }
                        className="px-2 py-1 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                      >
                        <option value="OFF">Off</option>
                        <option value="LOW">Low</option>
                        <option value="MEDIUM">Medium</option>
                        <option value="HIGH">High</option>
                      </select>
                    </td>
                    <td className="px-4 py-3">
                      <select
                        value={rule.strength}
                        onChange={(e) =>
                          updatePolicyRule(currentPolicy.id, rule.id, {
                            strength: e.target.value as PolicyStrength,
                          })
                        }
                        className="px-2 py-1 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                      >
                        <option value="LOW">Low</option>
                        <option value="MEDIUM">Medium</option>
                        <option value="HIGH">High</option>
                        <option value="INSANE">Insane</option>
                      </select>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {section === "passive" && (
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
          <table className="w-full text-xs">
            <thead className="bg-slate-50 dark:bg-slate-800/70 border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="px-4 py-2.5 text-left font-semibold text-slate-600 dark:text-slate-300 w-20">
                  Enabled
                </th>
                <th className="px-4 py-2.5 text-left font-semibold text-slate-600 dark:text-slate-300">
                  Passive Scanner
                </th>
                <th className="px-4 py-2.5 text-left font-semibold text-slate-600 dark:text-slate-300 w-28">
                  Risk
                </th>
                <th className="px-4 py-2.5 text-left font-semibold text-slate-600 dark:text-slate-300 w-24">
                  CWE
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {passiveRules.map((rule) => (
                <tr key={rule.id}>
                  <td className="px-4 py-3">
                    <input
                      type="checkbox"
                      checked={rule.enabled}
                      onChange={() => togglePassiveRule(rule.id)}
                      className="rounded border-slate-300 cursor-pointer"
                    />
                  </td>
                  <td className="px-4 py-3">
                    <div className="font-medium text-slate-900 dark:text-slate-100">
                      {rule.name}
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                      {rule.description}
                    </div>
                  </td>
                  <td className="px-4 py-3 text-slate-700 dark:text-slate-300">
                    {RISK_LABELS[rule.risk]}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-500">
                    CWE-{rule.cweId}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {section === "autotag" && (
        <div className="space-y-4">
          <form
            onSubmit={handleAddTagRule}
            className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-4 grid grid-cols-1 md:grid-cols-4 gap-3 items-end"
          >
            <div>
              <label className="block text-xs font-semibold mb-1">Tag Label</label>
              <input
                type="text"
                value={tagName}
                onChange={(e) => setTagName(e.target.value)}
                placeholder="e.g. GraphQL"
                className="w-full px-2.5 py-1.5 text-xs rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
              />
            </div>
            <div>
              <label className="block text-xs font-semibold mb-1">Location</label>
              <select
                value={tagLocation}
                onChange={(e) =>
                  setTagLocation(e.target.value as AutoTagRule["location"])
                }
                className="w-full px-2.5 py-1.5 text-xs rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
              >
                <option value="RESPONSE_BODY">Response Body</option>
                <option value="RESPONSE_HEADER">Response Header</option>
                <option value="REQUEST_URI">Request URI</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-semibold mb-1">Regex Pattern</label>
              <input
                type="text"
                value={tagRegex}
                onChange={(e) => setTagRegex(e.target.value)}
                placeholder="/graphql"
                className="w-full px-2.5 py-1.5 text-xs font-mono rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
              />
            </div>
            <button
              type="submit"
              className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded bg-blue-600 text-white hover:bg-blue-700 cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              Add Auto-Tag
            </button>
          </form>

          <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
            <table className="w-full text-xs">
              <thead className="bg-slate-50 dark:bg-slate-800/70 border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="px-4 py-2.5 text-left font-semibold text-slate-600 dark:text-slate-300 w-20">
                    Enabled
                  </th>
                  <th className="px-4 py-2.5 text-left font-semibold text-slate-600 dark:text-slate-300">
                    Tag
                  </th>
                  <th className="px-4 py-2.5 text-left font-semibold text-slate-600 dark:text-slate-300">
                    Location
                  </th>
                  <th className="px-4 py-2.5 text-left font-semibold text-slate-600 dark:text-slate-300">
                    Regex
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {autoTagRules.map((rule) => (
                  <tr key={rule.id}>
                    <td className="px-4 py-2.5">
                      <input
                        type="checkbox"
                        checked={rule.enabled}
                        onChange={() => toggleAutoTagRule(rule.id)}
                        className="rounded border-slate-300 cursor-pointer"
                      />
                    </td>
                    <td className="px-4 py-2.5 font-medium text-slate-900 dark:text-slate-100">
                      {rule.name}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400">
                      {rule.location}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-800 dark:text-slate-200">
                      {rule.regex}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
