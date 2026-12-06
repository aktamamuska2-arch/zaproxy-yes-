"use client";

import React, { useState } from "react";
import { ShieldCheck, Lock, Loader2 } from "lucide-react";
import { useZap } from "./ZapContext";

export function ConsentGateModal() {
  const {
    consentAccepted,
    requiresAccessKey,
    accessKeyUnlocked,
    acceptAuthorizationGate,
  } = useZap();

  const [checked, setChecked] = useState(false);
  const [passcode, setPasscode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const needsPrompt = !consentAccepted || (requiresAccessKey && !accessKeyUnlocked);
  if (!needsPrompt) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!consentAccepted && !checked) {
      setError("Please confirm that you have permission to test target applications.");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      await acceptAuthorizationGate(passcode);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authorization failed.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/70 backdrop-blur-xs flex items-center justify-center p-4">
      <div className="w-full max-w-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg shadow-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2.5">
          <ShieldCheck className="w-5 h-5 text-blue-600 dark:text-blue-400" />
          <h2 className="font-display text-base font-bold text-slate-900 dark:text-slate-100">
            Authorized Security Testing Agreement
          </h2>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4 text-xs">
          <p className="text-slate-600 dark:text-slate-300 leading-relaxed">
            AppSec Workbench sends live HTTP requests and active vulnerability probes from the server. Only scan endpoints you own or have explicit written permission to assess.
          </p>

          <div className="p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-600 dark:text-slate-400 space-y-1">
            <div>Built-in sandbox target: <span className="font-mono text-slate-800 dark:text-slate-200">/api/demo-target</span></div>
            <div>Private/loopback infrastructure targets are blocked by server policy.</div>
          </div>

          {!consentAccepted && (
            <label className="flex items-start gap-2.5 cursor-pointer pt-1">
              <input
                type="checkbox"
                checked={checked}
                onChange={(e) => setChecked(e.target.checked)}
                className="mt-0.5 rounded border-slate-300"
              />
              <span className="text-slate-800 dark:text-slate-200 font-medium leading-snug">
                I confirm that I will only scan targets I own or am explicitly authorized to test.
              </span>
            </label>
          )}

          {requiresAccessKey && !accessKeyUnlocked && (
            <div className="space-y-1.5">
              <label className="flex items-center gap-1.5 font-semibold text-slate-700 dark:text-slate-300">
                <Lock className="w-3.5 h-3.5" />
                Operator Access Key
              </label>
              <input
                type="password"
                required
                value={passcode}
                onChange={(e) => setPasscode(e.target.value)}
                placeholder="Enter server WORKBENCH_ACCESS_KEY"
                className="w-full px-3 py-2 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>
          )}

          {error && (
            <div className="p-2.5 rounded border border-red-200 bg-red-50 dark:border-red-900 dark:bg-red-950/40 text-red-700 dark:text-red-300">
              {error}
            </div>
          )}

          <div className="flex justify-end pt-2 border-t border-slate-200 dark:border-slate-800">
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold rounded bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-60 cursor-pointer"
            >
              {submitting && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              Confirm & Enter Workbench
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
