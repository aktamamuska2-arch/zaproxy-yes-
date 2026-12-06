import dns from "node:dns/promises";
import net from "node:net";

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    num = (num << 8) | n;
  }
  return num >>> 0;
}

function inCidr4(ipInt: number, baseStr: string, prefix: number): boolean {
  const base = ipv4ToInt(baseStr);
  if (base === null) return false;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (base & mask);
}

function normalizeIpv6(raw: string): string {
  return raw.replace(/^\[|\]$/g, "").split("%")[0].toLowerCase();
}

export function isPrivateOrReservedIp(rawIp: string): boolean {
  const ip = normalizeIpv6(rawIp);

  if (net.isIPv4(ip)) {
    const n = ipv4ToInt(ip);
    if (n === null) return true;
    return (
      inCidr4(n, "0.0.0.0", 8) ||
      inCidr4(n, "10.0.0.0", 8) ||
      inCidr4(n, "100.64.0.0", 10) ||
      inCidr4(n, "127.0.0.0", 8) ||
      inCidr4(n, "169.254.0.0", 16) ||
      inCidr4(n, "172.16.0.0", 12) ||
      inCidr4(n, "192.0.0.0", 24) ||
      inCidr4(n, "192.0.2.0", 24) ||
      inCidr4(n, "192.168.0.0", 16) ||
      inCidr4(n, "198.18.0.0", 15) ||
      inCidr4(n, "198.51.100.0", 24) ||
      inCidr4(n, "203.0.113.0", 24) ||
      inCidr4(n, "224.0.0.0", 4) ||
      inCidr4(n, "240.0.0.0", 4)
    );
  }

  if (net.isIPv6(ip)) {
    if (ip === "::" || ip === "::1") return true;

    // Handle IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
    if (ip.startsWith("::ffff:")) {
      const rest = ip.slice(7);
      if (net.isIPv4(rest)) {
        return isPrivateOrReservedIp(rest);
      }
      const hexParts = rest.split(":");
      if (hexParts.length === 2) {
        const hi = parseInt(hexParts[0], 16);
        const lo = parseInt(hexParts[1], 16);
        if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
          const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
          return isPrivateOrReservedIp(ipv4);
        }
      }
    }

    // Unique local (fc00::/7), link-local (fe80::/10), multicast (ff00::/8)
    const firstWordHex = ip.split(":")[0] || "0";
    const firstWord = parseInt(firstWordHex, 16);
    if (!Number.isNaN(firstWord)) {
      if ((firstWord & 0xfe00) === 0xfc00) return true; // fc00::/7
      if ((firstWord & 0xffc0) === 0xfe80) return true; // fe80::/10
      if ((firstWord & 0xff00) === 0xff00) return true; // ff00::/8
    }
    return false;
  }

  return true;
}

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata.goog",
  "169.254.169.254",
]);

export function matchesScopeRegexes(
  uri: string,
  includeRegexes?: string[],
  excludeRegexes?: string[]
): boolean {
  if (excludeRegexes && excludeRegexes.length > 0) {
    for (const pattern of excludeRegexes) {
      if (!pattern.trim()) continue;
      try {
        if (new RegExp(pattern, "i").test(uri)) {
          return false;
        }
      } catch {
        // Ignore invalid user regex
      }
    }
  }

  if (includeRegexes && includeRegexes.length > 0) {
    const validIncludes = includeRegexes.filter((p) => p.trim().length > 0);
    if (validIncludes.length > 0) {
      return validIncludes.some((pattern) => {
        try {
          return new RegExp(pattern, "i").test(uri);
        } catch {
          return false;
        }
      });
    }
  }

  return true;
}

export function isBuiltInDemoTarget(
  parsed: URL,
  requestHost?: string | null
): boolean {
  const isDemoPath =
    parsed.pathname === "/api/demo-target" ||
    parsed.pathname.startsWith("/api/demo-target/");
  if (!isDemoPath) return false;

  const hostname = normalizeIpv6(parsed.hostname);
  const reqHostName = (requestHost || "").split(":")[0].toLowerCase();
  const reqPort = (requestHost || "").split(":")[1] || "";
  const urlPort = parsed.port || (parsed.protocol === "https:" ? "443" : "80");

  if (reqHostName && hostname === reqHostName) {
    if (!reqPort || reqPort === urlPort || (parsed.protocol === "https:" && urlPort === "443")) {
      return true;
    }
  }

  const localPort = process.env.PORT || "3000";
  if (
    (hostname === "127.0.0.1" || hostname === "localhost") &&
    parsed.port === localPort
  ) {
    return true;
  }

  return false;
}

export interface UrlValidationOptions {
  requestHost?: string | null;
  includeRegexes?: string[];
  excludeRegexes?: string[];
  resolveDns?: (hostname: string) => Promise<string[]>;
}

export async function validateAndResolveTargetUrl(
  rawUrl: string,
  options: UrlValidationOptions = {}
): Promise<{ displayUrl: URL; fetchUrl: string; isDemoTarget: boolean }> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("Invalid target URL format.");
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Only http:// and https:// schemes are permitted.");
  }

  if (parsed.username || parsed.password) {
    throw new Error("Embedded URL credentials are not permitted.");
  }

  if (!matchesScopeRegexes(parsed.toString(), options.includeRegexes, options.excludeRegexes)) {
    throw new Error("Target URL is outside the configured context scope.");
  }

  const hostname = normalizeIpv6(parsed.hostname);

  // Check optional server-wide target allowlist
  const allowlistEnv = (process.env.ALLOWED_SCAN_HOSTS || "").trim();
  const isDemo = isBuiltInDemoTarget(parsed, options.requestHost);
  if (allowlistEnv && !isDemo) {
    const allowedHosts = allowlistEnv
      .split(",")
      .map((h) => h.trim().toLowerCase())
      .filter(Boolean);
    if (!allowedHosts.includes(hostname)) {
      throw new Error(
        `Host '${hostname}' is not in ALLOWED_SCAN_HOSTS allowlist.`
      );
    }
  }

  if (isDemo) {
    const localPort = process.env.PORT || "3000";
    const internal = new URL(
      parsed.pathname + parsed.search,
      `http://127.0.0.1:${localPort}`
    );
    return {
      displayUrl: parsed,
      fetchUrl: internal.toString(),
      isDemoTarget: true,
    };
  }

  const allowLocalTargets = process.env.ALLOW_LOCAL_SCAN_TARGETS === "true";

  if (!allowLocalTargets && BLOCKED_HOSTNAMES.has(hostname)) {
    throw new Error(`Target host '${hostname}' is blocked by SSRF policy.`);
  }

  if (net.isIP(hostname)) {
    if (!allowLocalTargets && isPrivateOrReservedIp(hostname)) {
      throw new Error(`Private or reserved IP '${hostname}' is blocked by SSRF policy.`);
    }
    return {
      displayUrl: parsed,
      fetchUrl: parsed.toString(),
      isDemoTarget: false,
    };
  }

  const lookupFn =
    options.resolveDns ||
    (async (host: string) => {
      const records = await dns.lookup(host, { all: true });
      return records.map((r) => r.address);
    });

  let addresses: string[];
  try {
    addresses = await lookupFn(hostname);
  } catch {
    throw new Error(`Unable to resolve target hostname '${hostname}'.`);
  }

  if (addresses.length === 0) {
    throw new Error(`No DNS records found for '${hostname}'.`);
  }

  if (!allowLocalTargets) {
    for (const addr of addresses) {
      if (isPrivateOrReservedIp(addr)) {
        throw new Error(
          `Target hostname '${hostname}' resolves to private/reserved IP (${addr}) and is blocked by SSRF policy.`
        );
      }
    }
  }

  return {
    displayUrl: parsed,
    fetchUrl: parsed.toString(),
    isDemoTarget: false,
  };
}
