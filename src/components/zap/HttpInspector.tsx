"use client";

import React, { useMemo, useState } from "react";
import { RotateCcw, Copy, Check } from "lucide-react";
import { HttpMessageRecord } from "@/lib/zap/types";
import { useZap } from "./ZapContext";

type InspectorPane = "request" | "response";
type ViewFormat = "split" | "raw" | "params" | "hex";

function toHexDump(text: string): string {
  const bytes = new TextEncoder().encode(text.slice(0, 2048));
  const lines: string[] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const slice = bytes.slice(i, i + 16);
    const offset = i.toString(16).padStart(8, "0");
    const hex = Array.from(slice)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join(" ")
      .padEnd(47, " ");
    const ascii = Array.from(slice)
      .map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : "."))
      .join("");
    lines.push(`${offset}  ${hex}  |${ascii}|`);
  }
  return lines.join("\n") || "(empty payload)";
}

export function HttpInspector({ message }: { message: HttpMessageRecord | null }) {
  const { openResendInEditor, updateMessageNote, updateMessageTags } = useZap();
  const [pane, setPane] = useState<InspectorPane>("response");
  const [format, setFormat] = useState<ViewFormat>("split");
  const [copied, setCopied] = useState(false);
  const [newTag, setNewTag] = useState("");

  const rawRequest = useMemo(() => {
    if (!message) return "";
    let pathAndQuery = "/";
    try {
      const u = new URL(message.uri);
      pathAndQuery = `${u.pathname}${u.search}`;
    } catch {
      pathAndQuery = message.path + message.query;
    }
    const headers = message.requestHeaders
      .map((h) => `${h.name}: ${h.value}`)
      .join("\n");
    return `${message.method} ${pathAndQuery} HTTP/1.1\n${headers}\n\n${message.requestBody}`;
  }, [message]);

  const rawResponse = useMemo(() => {
    if (!message) return "";
    const headers = message.responseHeaders
      .map((h) => `${h.name}: ${h.value}`)
      .join("\n");
    return `HTTP/1.1 ${message.statusCode} ${message.reasonPhrase}\n${headers}\n\n${message.responseBody}`;
  }, [message]);

  if (!message) {
    return (
      <div className="h-full flex items-center justify-center p-8 text-xs text-slate-500 dark:text-slate-400">
        Select an HTTP message in History to inspect its request, response, parameters, and headers.
      </div>
    );
  }

  const activeText = pane === "request" ? rawRequest : rawResponse;

  const handleCopy = () => {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      navigator.clipboard.writeText(activeText);
      setCopied(true);
      setTimeout(() => setCopied(false), 1200);
    }
  };

  const handleAddTag = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newTag.trim();
    if (!trimmed) return;
    if (!message.tags.includes(trimmed)) {
      updateMessageTags(message.id, [...message.tags, trimmed]);
    }
    setNewTag("");
  };

  return (
    <div className="flex flex-col h-full bg-white dark:bg-slate-900">
      {/* Toolbar */}
      <div className="px-4 py-2 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-4">
          <div className="inline-flex p-0.5 rounded bg-slate-100 dark:bg-slate-800">
            <button
              type="button"
              onClick={() => setPane("request")}
              className={`px-3 py-1 text-xs font-medium rounded transition-colors cursor-pointer ${
                pane === "request"
                  ? "bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm"
                  : "text-slate-600 dark:text-slate-400"
              }`}
            >
              Request
            </button>
            <button
              type="button"
              onClick={() => setPane("response")}
              className={`px-3 py-1 text-xs font-medium rounded transition-colors cursor-pointer ${
                pane === "response"
                  ? "bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm"
                  : "text-slate-600 dark:text-slate-400"
              }`}
            >
              Response
            </button>
          </div>

          <div className="inline-flex p-0.5 rounded bg-slate-100 dark:bg-slate-800">
            {(["split", "raw", "params", "hex"] as ViewFormat[]).map((v) => (
              <button
                key={v}
                type="button"
                onClick={() => setFormat(v)}
                className={`px-2.5 py-1 text-xs font-medium rounded capitalize transition-colors cursor-pointer ${
                  format === v
                    ? "bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm"
                    : "text-slate-600 dark:text-slate-400"
                }`}
              >
                {v === "params" ? "Params" : v}
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
            {copied ? "Copied" : "Copy"}
          </button>
          <button
            type="button"
            onClick={() => openResendInEditor(message)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded bg-blue-600 text-white hover:bg-blue-700 cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            Open / Resend
          </button>
        </div>
      </div>

      {/* Content */}
      <div className="flex-1 overflow-auto p-4 space-y-4">
        {format === "split" && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div>
              <div className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">
                {pane === "request" ? "Request Headers" : "Response Headers"}
              </div>
              <div className="border border-slate-200 dark:border-slate-800 rounded overflow-hidden">
                <table className="w-full text-xs">
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {(pane === "request"
                      ? message.requestHeaders
                      : message.responseHeaders
                    ).map((h, i) => (
                      <tr key={`${h.name}-${i}`}>
                        <td className="px-2.5 py-1.5 font-mono font-medium text-slate-700 dark:text-slate-300 w-44 align-top">
                          {h.name}
                        </td>
                        <td className="px-2.5 py-1.5 font-mono text-slate-600 dark:text-slate-400 break-all">
                          {h.value}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div>
              <div className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">
                {pane === "request" ? "Request Body" : "Response Body"}
              </div>
              <pre className="p-3 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 font-mono text-xs text-slate-800 dark:text-slate-200 whitespace-pre-wrap break-words max-h-72 overflow-auto">
                {(pane === "request" ? message.requestBody : message.responseBody) ||
                  "(empty body)"}
              </pre>
            </div>
          </div>
        )}

        {format === "raw" && (
          <pre className="p-3 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 font-mono text-xs text-slate-800 dark:text-slate-200 whitespace-pre-wrap break-words">
            {activeText}
          </pre>
        )}

        {format === "params" && (
          <div className="border border-slate-200 dark:border-slate-800 rounded overflow-hidden">
            {message.params.length === 0 ? (
              <div className="p-4 text-xs text-slate-500 dark:text-slate-400">
                No URL query, form, JSON, or cookie parameters detected in this request.
              </div>
            ) : (
              <table className="w-full text-xs">
                <thead className="bg-slate-50 dark:bg-slate-800/60 border-b border-slate-200 dark:border-slate-800">
                  <tr>
                    <th className="px-3 py-2 text-left font-semibold text-slate-600 dark:text-slate-300">
                      Type
                    </th>
                    <th className="px-3 py-2 text-left font-semibold text-slate-600 dark:text-slate-300">
                      Parameter Name
                    </th>
                    <th className="px-3 py-2 text-left font-semibold text-slate-600 dark:text-slate-300">
                      Value
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {message.params.map((p, idx) => (
                    <tr key={`${p.type}-${p.name}-${idx}`}>
                      <td className="px-3 py-2 font-mono text-slate-600 dark:text-slate-400">
                        {p.type}
                      </td>
                      <td className="px-3 py-2 font-mono font-medium text-slate-900 dark:text-slate-100">
                        {p.name}
                      </td>
                      <td className="px-3 py-2 font-mono text-slate-600 dark:text-slate-400 break-all">
                        {p.value}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {format === "hex" && (
          <pre className="p-3 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 font-mono text-[11px] text-slate-800 dark:text-slate-200 overflow-x-auto">
            {toHexDump(activeText)}
          </pre>
        )}

        {/* Tags & Notes footer */}
        <div className="pt-3 border-t border-slate-200 dark:border-slate-800 grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="space-y-1.5">
            <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
              Message Note
            </label>
            <input
              type="text"
              value={message.note}
              onChange={(e) => updateMessageNote(message.id, e.target.value)}
              placeholder="Add security analyst note..."
              className="w-full px-2.5 py-1.5 text-xs rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
              Tags
            </label>
            <form onSubmit={handleAddTag} className="flex items-center gap-2">
              <input
                type="text"
                value={newTag}
                onChange={(e) => setNewTag(e.target.value)}
                placeholder="Add tag (e.g. Auth, Review)"
                className="flex-1 px-2.5 py-1.5 text-xs rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
              <button
                type="submit"
                className="px-3 py-1.5 text-xs font-medium rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
              >
                Add
              </button>
            </form>
            {message.tags.length > 0 && (
              <div className="flex flex-wrap items-center gap-2 text-xs text-slate-600 dark:text-slate-400 pt-1">
                {message.tags.map((tag) => (
                  <button
                    key={tag}
                    type="button"
                    onClick={() =>
                      updateMessageTags(
                        message.id,
                        message.tags.filter((t) => t !== tag)
                      )
                    }
                    title="Click to remove tag"
                    className="font-mono hover:text-red-600 dark:hover:text-red-400 cursor-pointer"
                  >
                    #{tag} ×
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
