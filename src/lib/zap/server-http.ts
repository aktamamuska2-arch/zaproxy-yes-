import { extractParamsFromMessage } from "./passive-scanner";
import { validateAndResolveTargetUrl } from "./ssrf";
import { HistoryType, HttpHeaderEntry, HttpMessageRecord } from "./types";

const MAX_RESPONSE_BYTES = 120_000;
const MAX_REDIRECTS = 5;
const REQUEST_TIMEOUT_MS = 10_000;

async function readBoundedResponseText(res: Response): Promise<{
  text: string;
  byteLength: number;
  truncated: boolean;
}> {
  if (!res.body) {
    return { text: "", byteLength: 0, truncated: false };
  }

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;

      if (total + value.byteLength > MAX_RESPONSE_BYTES) {
        const remaining = MAX_RESPONSE_BYTES - total;
        if (remaining > 0) {
          chunks.push(value.subarray(0, remaining));
          total += remaining;
        }
        truncated = true;
        await reader.cancel();
        break;
      }

      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }

  const decoder = new TextDecoder("utf-8", { fatal: false });
  return {
    text: decoder.decode(merged),
    byteLength: total,
    truncated,
  };
}

export async function executeHttpMessage(options: {
  uri: string;
  method: string;
  requestHeaders?: HttpHeaderEntry[];
  requestBody?: string;
  historyType?: HistoryType;
  followRedirects?: boolean;
  requestHost?: string | null;
  includeRegexes?: string[];
  excludeRegexes?: string[];
  signal?: AbortSignal;
}): Promise<Omit<HttpMessageRecord, "id">> {
  let currentMethod = (options.method || "GET").toUpperCase();
  const reqHeaders = options.requestHeaders || [
    { name: "User-Agent", value: "AppSec-Workbench/1.0" },
    { name: "Accept", value: "text/html,application/json,*/*;q=0.8" },
  ];
  let currentBody = options.requestBody || "";

  let currentDisplayUri = options.uri;
  let hops = 0;
  let finalResponse: Response | null = null;
  let finalDisplayUrl: URL | null = null;
  const start = Date.now();

  while (true) {
    const validated = await validateAndResolveTargetUrl(currentDisplayUri, {
      requestHost: options.requestHost,
      includeRegexes: options.includeRegexes,
      excludeRegexes: options.excludeRegexes,
    });

    finalDisplayUrl = validated.displayUrl;

    const fetchHeaders = new Headers();
    for (const h of reqHeaders) {
      const lower = h.name?.toLowerCase() || "";
      if (lower && lower !== "host" && lower !== "content-length") {
        fetchHeaders.set(h.name, h.value);
      }
    }

    const controller = new AbortController();
    const onAbort = () => controller.abort();
    if (options.signal) {
      if (options.signal.aborted) {
        throw new Error("Scan cancelled by operator.");
      }
      options.signal.addEventListener("abort", onAbort, { once: true });
    }
    const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

    let res: Response;
    try {
      res = await fetch(validated.fetchUrl, {
        method: currentMethod,
        headers: fetchHeaders,
        body:
          currentMethod !== "GET" && currentMethod !== "HEAD" && currentBody
            ? currentBody
            : undefined,
        redirect: "manual",
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timeout);
      if (options.signal) {
        options.signal.removeEventListener("abort", onAbort);
      }
    }

    const isRedirect = res.status >= 300 && res.status < 400;
    const location = res.headers.get("location");
    if (options.followRedirects && isRedirect && location) {
      // Cancel body stream of redirect response before hopping
      await res.body?.cancel().catch(() => undefined);
      if (hops >= MAX_REDIRECTS) {
        throw new Error(`Exceeded maximum redirect hops (${MAX_REDIRECTS}).`);
      }
      hops += 1;
      currentDisplayUri = new URL(location, validated.displayUrl).toString();
      if (res.status === 301 || res.status === 302 || res.status === 303) {
        currentMethod = "GET";
        currentBody = "";
      }
      continue;
    }

    finalResponse = res;
    break;
  }

  const rttMs = Math.max(1, Date.now() - start);
  const { text: responseBody, byteLength } = await readBoundedResponseText(
    finalResponse
  );

  const responseHeaders: HttpHeaderEntry[] = [];
  const rawGetSetCookie = (
    finalResponse.headers as unknown as { getSetCookie?: () => string[] }
  ).getSetCookie;
  const setCookies =
    typeof rawGetSetCookie === "function"
      ? rawGetSetCookie.call(finalResponse.headers)
      : [];
  finalResponse.headers.forEach((value, name) => {
    if (name.toLowerCase() === "set-cookie" && setCookies.length > 0) {
      return;
    }
    responseHeaders.push({ name, value });
  });
  for (const sc of setCookies) {
    responseHeaders.push({ name: "set-cookie", value: sc });
  }

  const contentType = finalResponse.headers.get("content-type") || "text/plain";
  const displayUrl = finalDisplayUrl!;

  return {
    timestamp: new Date().toISOString(),
    method: currentMethod,
    uri: displayUrl.toString(),
    host: `${displayUrl.protocol}//${displayUrl.host}`,
    path: displayUrl.pathname || "/",
    query: displayUrl.search,
    requestHeaders: reqHeaders,
    requestBody: currentBody,
    statusCode: finalResponse.status,
    reasonPhrase: finalResponse.statusText || "OK",
    responseHeaders,
    responseBody,
    contentType,
    rttMs,
    sizeBytes: byteLength,
    historyType: options.historyType || "MANUAL",
    tags: [],
    note: "",
    params: extractParamsFromMessage(displayUrl.toString(), reqHeaders, currentBody),
  };
}
