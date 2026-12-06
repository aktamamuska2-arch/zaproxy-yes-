"use client";

import React, { useEffect, useState } from "react";
import { X, Send, Loader2 } from "lucide-react";
import { HttpHeaderEntry } from "@/lib/zap/types";
import { useZap } from "./ZapContext";

export function ManualRequestModal() {
  const {
    manualEditorOpen,
    setManualEditorOpen,
    manualDraft,
    setManualDraft,
    sendManualRequest,
    setActiveTab,
  } = useZap();

  const [followRedirects, setFollowRedirects] = useState(false);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (manualEditorOpen && !manualDraft.uri && typeof window !== "undefined") {
      setManualDraft((prev) => ({
        ...prev,
        uri: `${window.location.origin}/api/demo-target/products?category=electronics`,
      }));
    }
  }, [manualDraft.uri, manualEditorOpen, setManualDraft]);

  if (!manualEditorOpen) return null;

  const parseHeaders = (text: string): HttpHeaderEntry[] => {
    return text
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => {
        const idx = line.indexOf(":");
        if (idx <= 0) return { name: line, value: "" };
        return {
          name: line.slice(0, idx).trim(),
          value: line.slice(idx + 1).trim(),
        };
      });
  };

  const handleSend = async (e: React.FormEvent) => {
    e.preventDefault();
    setSending(true);
    setError(null);
    try {
      const sent = await sendManualRequest({
        method: manualDraft.method,
        uri: manualDraft.uri,
        requestHeaders: parseHeaders(manualDraft.headersText),
        requestBody: manualDraft.body,
        followRedirects,
      });
      if (sent) {
        setManualEditorOpen(false);
        setActiveTab("history");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to send request");
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4">
      <div className="w-full max-w-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg shadow-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <h2 className="font-display text-sm font-bold text-slate-900 dark:text-slate-100">
            Manual Request Editor
          </h2>
          <button
            type="button"
            onClick={() => setManualEditorOpen(false)}
            className="p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
            aria-label="Close Manual Request Editor"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSend} className="p-5 space-y-4">
          <div className="flex gap-2">
            <select
              value={manualDraft.method}
              onChange={(e) =>
                setManualDraft((prev) => ({ ...prev, method: e.target.value }))
              }
              className="px-3 py-2 text-xs font-mono font-semibold rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            >
              {["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
            <input
              type="url"
              required
              value={manualDraft.uri}
              onChange={(e) =>
                setManualDraft((prev) => ({ ...prev, uri: e.target.value }))
              }
              placeholder="https://example.com/api/resource"
              className="flex-1 px-3 py-2 text-xs font-mono rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
              HTTP Headers (one Header: Value per line)
            </label>
            <textarea
              rows={4}
              value={manualDraft.headersText}
              onChange={(e) =>
                setManualDraft((prev) => ({ ...prev, headersText: e.target.value }))
              }
              className="w-full p-2.5 text-xs font-mono rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
              Request Body
            </label>
            <textarea
              rows={5}
              value={manualDraft.body}
              onChange={(e) =>
                setManualDraft((prev) => ({ ...prev, body: e.target.value }))
              }
              placeholder="Optional form or JSON payload..."
              className="w-full p-2.5 text-xs font-mono rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
          </div>

          {error && (
            <div className="p-2.5 rounded border border-red-200 bg-red-50 dark:border-red-900 dark:bg-red-950/40 text-xs text-red-700 dark:text-red-300">
              {error}
            </div>
          )}

          <div className="flex items-center justify-between pt-2 border-t border-slate-200 dark:border-slate-800">
            <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400 cursor-pointer">
              <input
                type="checkbox"
                checked={followRedirects}
                onChange={(e) => setFollowRedirects(e.target.checked)}
                className="rounded border-slate-300"
              />
              Follow Redirects
            </label>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setManualEditorOpen(false)}
                className="px-4 py-2 text-xs font-medium rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={sending}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold rounded bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-60 cursor-pointer"
              >
                {sending ? (
                  <>
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    Sending...
                  </>
                ) : (
                  <>
                    <Send className="w-3.5 h-3.5" />
                    Send Request
                  </>
                )}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
