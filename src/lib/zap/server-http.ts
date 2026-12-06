import { extractParamsFromMessage } from "./passive-scanner";
import { HistoryType, HttpHeaderEntry, HttpMessageRecord } from "./types";

const BLOCKED_HOSTS = new Set([
  "169.254.169.254",
  "metadata.google.internal",
  "metadata.goog",
]);

export function validateAndResolveFetchUrl(
  rawUrl: string,
  requestHost?: string | null
): { displayUrl: URL; fetchUrl: string } {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Only http:// and https:// URLs are supported.");
  }
  const hostname = parsed.hostname.toLowerCase();
  if (BLOCKED_HOSTS.has(hostname)) {
    throw new Error("Target host is blocked by security policy.");
  }

  let fetchUrl = parsed.toString();
  const normalizedReqHost = (requestHost || "").split(":")[0].toLowerCase();
  if (
    parsed.pathname.startsWith("/api/demo-target") ||
    (normalizedReqHost && hostname === normalizedReqHost) ||
    hostname === "localhost" ||
    hostname === "127.0.0.1"
  ) {
    const internal = new URL(parsed.pathname + parsed.search, "http://127.0.0.1:3000");
    fetchUrl = internal.toString();
  }

  return { displayUrl: parsed, fetchUrl };
}

export async function executeHttpMessage(options: {
  uri: string;
  method: string;
  requestHeaders?: HttpHeaderEntry[];
  requestBody?: string;
  historyType?: HistoryType;
  followRedirects?: boolean;
  requestHost?: string | null;
}): Promise<Omit<HttpMessageRecord, "id">> {
  const method = (options.method || "GET").toUpperCase();
  const reqHeaders = options.requestHeaders || [
    { name: "User-Agent", value: "ZAP/2.16.0 (Web Security Workbench)" },
    { name: "Accept", value: "text/html,application/json,*/*;q=0.8" },
  ];
  const reqBody = options.requestBody || "";

  const { displayUrl, fetchUrl } = validateAndResolveFetchUrl(
    options.uri,
    options.requestHost
  );

  const fetchHeaders = new Headers();
  for (const h of reqHeaders) {
    if (h.name && h.name.toLowerCase() !== "host" && h.name.toLowerCase() !== "content-length") {
      fetchHeaders.set(h.name, h.value);
    }
  }

  const start = Date.now();
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);

  let res: Response;
  try {
    res = await fetch(fetchUrl, {
      method,
      headers: fetchHeaders,
      body: method !== "GET" && method !== "HEAD" && reqBody ? reqBody : undefined,
      redirect: options.followRedirects ? "follow" : "manual",
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timeout);
  }

  const rttMs = Math.max(1, Date.now() - start);
  const responseBody = await res.text();

  const responseHeaders: HttpHeaderEntry[] = [];
  const rawGetSetCookie = (res.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  const setCookies = typeof rawGetSetCookie === "function" ? rawGetSetCookie.call(res.headers) : [];
  res.headers.forEach((value, name) => {
    if (name.toLowerCase() === "set-cookie" && setCookies.length > 0) {
      return;
    }
    responseHeaders.push({ name, value });
  });
  for (const sc of setCookies) {
    responseHeaders.push({ name: "set-cookie", value: sc });
  }

  const contentType = res.headers.get("content-type") || "text/plain";
  const sizeBytes = Buffer.byteLength(responseBody, "utf8");

  return {
    timestamp: new Date().toISOString(),
    method,
    uri: displayUrl.toString(),
    host: `${displayUrl.protocol}//${displayUrl.host}`,
    path: displayUrl.pathname || "/",
    query: displayUrl.search,
    requestHeaders: reqHeaders,
    requestBody: reqBody,
    statusCode: res.status,
    reasonPhrase: res.statusText || "OK",
    responseHeaders,
    responseBody: responseBody.slice(0, 120000),
    contentType,
    rttMs,
    sizeBytes,
    historyType: options.historyType || "MANUAL",
    tags: [],
    note: "",
    params: extractParamsFromMessage(displayUrl.toString(), reqHeaders, reqBody),
  };
}
