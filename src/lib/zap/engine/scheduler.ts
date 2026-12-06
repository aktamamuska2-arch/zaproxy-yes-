import { HttpMessageRecord } from "../types";

export interface AdaptiveSchedulerMetrics {
  throttledCount: number;
  wafDetected: boolean;
  totalRetries: number;
}

const WAF_SIGNATURES = [
  /attention required! \| cloudflare/i,
  /access denied.*incapsula/i,
  /request blocked by.*waf/i,
  /mod_security|modsecurity/i,
  /akamai\s*ghost/i,
];

export class AdaptiveHostScheduler {
  private readonly maxConcurrentPerHost: number;
  private activePerHost = new Map<string, number>();
  private backoffMsPerHost = new Map<string, number>();
  public throttledCount = 0;
  public wafDetected = false;
  public totalRetries = 0;

  constructor(maxConcurrentPerHost = 4) {
    this.maxConcurrentPerHost = maxConcurrentPerHost;
  }

  private getHostKey(uri: string): string {
    try {
      return new URL(uri).host;
    } catch {
      return "default";
    }
  }

  async schedule<T>(
    uri: string,
    task: () => Promise<T>,
    signal?: AbortSignal
  ): Promise<T> {
    const hostKey = this.getHostKey(uri);
    while ((this.activePerHost.get(hostKey) || 0) >= this.maxConcurrentPerHost) {
      if (signal?.aborted) throw new Error("Scan cancelled by operator.");
      await new Promise((r) => setTimeout(r, 25));
    }

    const pendingBackoff = this.backoffMsPerHost.get(hostKey) || 0;
    if (pendingBackoff > 0) {
      await new Promise((r) => setTimeout(r, Math.min(pendingBackoff, 1200)));
    }

    this.activePerHost.set(hostKey, (this.activePerHost.get(hostKey) || 0) + 1);
    try {
      return await task();
    } finally {
      const current = this.activePerHost.get(hostKey) || 1;
      this.activePerHost.set(hostKey, Math.max(0, current - 1));
    }
  }

  observeResponse(msg: Omit<HttpMessageRecord, "id">): { shouldRetry: boolean } {
    const hostKey = this.getHostKey(msg.uri);
    const serverHeader =
      msg.responseHeaders.find((h) => h.name.toLowerCase() === "server")?.value || "";
    const isWaf =
      WAF_SIGNATURES.some((re) => re.test(msg.responseBody)) ||
      (msg.statusCode === 403 && /cloudflare|akamai|imperva/i.test(serverHeader));

    if (isWaf) {
      this.wafDetected = true;
    }

    if (msg.statusCode === 429 || msg.statusCode === 503) {
      this.throttledCount += 1;
      this.totalRetries += 1;
      const prev = this.backoffMsPerHost.get(hostKey) || 100;
      this.backoffMsPerHost.set(hostKey, Math.min(prev * 2, 1200));
      return { shouldRetry: true };
    }

    // Decay backoff smoothly after healthy response
    const prev = this.backoffMsPerHost.get(hostKey) || 0;
    if (prev > 0) {
      this.backoffMsPerHost.set(hostKey, prev <= 50 ? 0 : Math.floor(prev / 2));
    }
    return { shouldRetry: false };
  }

  getMetrics(): AdaptiveSchedulerMetrics {
    return {
      throttledCount: this.throttledCount,
      wafDetected: this.wafDetected,
      totalRetries: this.totalRetries,
    };
  }
}
