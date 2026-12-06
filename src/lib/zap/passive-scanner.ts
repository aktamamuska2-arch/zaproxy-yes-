import { RULE_METADATA_MAP } from "./engine/evidence";
import {
  AutoTagRule,
  DiscoveredParam,
  HttpHeaderEntry,
  HttpMessageRecord,
  HttpParamEntry,
  HttpSessionEntry,
  PassiveRuleConfig,
  ZapAlert,
} from "./types";

function findHeader(headers: HttpHeaderEntry[], name: string): string | undefined {
  const lower = name.toLowerCase();
  return headers.find((h) => h.name.toLowerCase() === lower)?.value;
}

function getAllHeaders(headers: HttpHeaderEntry[], name: string): string[] {
  const lower = name.toLowerCase();
  return headers
    .filter((h) => h.name.toLowerCase() === lower)
    .map((h) => h.value);
}

export function buildAlertId(
  pluginId: number,
  method: string,
  uri: string,
  param = ""
): string {
  return `${pluginId}:${method.toUpperCase()}:${uri}:${param}`;
}

export function runPassiveScanOnMessage(
  msg: HttpMessageRecord,
  rules: PassiveRuleConfig[],
  antiCsrfTokenNames: string[]
): ZapAlert[] {
  const alerts: ZapAlert[] = [];
  const enabledMap = new Map(rules.filter((r) => r.enabled).map((r) => [r.id, r]));
  const contentType = (findHeader(msg.responseHeaders, "content-type") || "").toLowerCase();
  const isHtml = contentType.includes("text/html") || msg.responseBody.trim().startsWith("<!DOCTYPE") || msg.responseBody.trim().startsWith("<html");
  const now = new Date().toISOString();

  const pushAlert = (
    pluginId: number,
    overrides: Partial<ZapAlert> & {
      name: string;
      description: string;
      solution: string;
      evidence: string;
      otherInfo?: string;
      param?: string;
      reference?: string;
    }
  ) => {
    const rule = enabledMap.get(pluginId);
    if (!rule) return;
    const meta = RULE_METADATA_MAP[pluginId];
    alerts.push({
      id: buildAlertId(pluginId, msg.method, msg.uri, overrides.param || ""),
      pluginId,
      pluginVersion: "2.0.0",
      alertRef: `${pluginId}-1`,
      name: overrides.name,
      risk: rule.risk,
      confidence: 2,
      verificationStatus: "CONFIRMED",
      source: "PASSIVE",
      uri: msg.uri,
      method: msg.method,
      param: overrides.param || "",
      attack: "",
      evidence: overrides.evidence,
      inputVector: "",
      description: overrides.description,
      otherInfo: overrides.otherInfo || "",
      solution: overrides.solution,
      reference:
        overrides.reference ||
        `https://cwe.mitre.org/data/definitions/${rule.cweId}.html`,
      cweId: rule.cweId,
      wascId: rule.wascId,
      owaspTop10: meta?.owaspTop10,
      asvs: meta?.asvs,
      cvssVector: meta?.cvssVector,
      cvssScore: meta?.cvssScore,
      historyId: msg.id,
      tags: {
        [`CWE-${rule.cweId}`]: `https://cwe.mitre.org/data/definitions/${rule.cweId}.html`,
        ...(meta?.owaspTop10 ? { [meta.owaspTop10]: "https://owasp.org/Top10/" } : {}),
      },
      timestamp: now,
    });
  };

  // 10038: CSP Header Not Set
  if (isHtml && !findHeader(msg.responseHeaders, "content-security-policy")) {
    pushAlert(10038, {
      name: "Content Security Policy (CSP) Header Not Set",
      description:
        "Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks.",
      solution:
        "Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.",
      evidence: "Missing Content-Security-Policy response header on HTML document",
      reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
    });
  }

  // 10020: Missing Anti-clickjacking Header
  if (isHtml) {
    const xfo = findHeader(msg.responseHeaders, "x-frame-options");
    const csp = findHeader(msg.responseHeaders, "content-security-policy") || "";
    if (!xfo && !csp.toLowerCase().includes("frame-ancestors")) {
      pushAlert(10020, {
        name: "Missing Anti-clickjacking Header",
        description:
          "The response does not protect against 'ClickJacking' attacks. It should include either Content-Security-Policy with 'frame-ancestors' directive or X-Frame-Options.",
        solution:
          "Modern Web browsers support the Content-Security-Policy and X-Frame-Options HTTP headers. Ensure one of them is set on all web pages returned by your site/app.",
        evidence: "Missing X-Frame-Options and CSP frame-ancestors directive",
      });
    }
  }

  // 10021: X-Content-Type-Options Header Missing
  const xcto = findHeader(msg.responseHeaders, "x-content-type-options");
  if (!xcto || xcto.toLowerCase() !== "nosniff") {
    pushAlert(10021, {
      name: "X-Content-Type-Options Header Missing",
      description:
        "The Anti-MIME-Sniffing header X-Content-Type-Options was not set to 'nosniff'. This allows older versions of Internet Explorer and Chrome to perform MIME-sniffing on the response body.",
      solution:
        "Ensure that the application/web server sets the Content-Type header appropriately, and that it sets the X-Content-Type-Options header to 'nosniff' for all web pages.",
      evidence: xcto ? `X-Content-Type-Options: ${xcto}` : "Header not present",
    });
  }

  // 10035: Strict-Transport-Security Header Not Set
  if (!findHeader(msg.responseHeaders, "strict-transport-security")) {
    pushAlert(10035, {
      name: "Strict-Transport-Security Header Not Set",
      description:
        "HTTP Strict Transport Security (HSTS) is a web security policy mechanism whereby a web server declares that complying user agents are to interact with it using only secure HTTPS connections.",
      solution:
        "Ensure that your web server, application server, load balancer, etc. is configured to enforce Strict-Transport-Security.",
      evidence: "Missing Strict-Transport-Security header",
    });
  }

  // 10010 & 10054: Set-Cookie checks
  const setCookies = getAllHeaders(msg.responseHeaders, "set-cookie");
  for (const cookieHeader of setCookies) {
    const cookieName = cookieHeader.split("=")[0]?.trim() || "cookie";
    const lower = cookieHeader.toLowerCase();
    if (!lower.includes("httponly")) {
      pushAlert(10010, {
        name: "Cookie No HttpOnly Flag",
        param: cookieName,
        description:
          "A cookie has been set without the HttpOnly flag, which means that the cookie can be accessed by JavaScript. If a malicious script can be run on this page then the cookie will be accessible and can be transmitted to another site.",
        solution:
          "Ensure that the HttpOnly flag is set for all cookies containing sensitive session identifiers.",
        evidence: cookieHeader,
      });
    }
    if (!lower.includes("samesite=")) {
      pushAlert(10054, {
        name: "Cookie without SameSite Attribute",
        param: cookieName,
        description:
          "A cookie has been set without the SameSite attribute, which means that the cookie can be sent as a result of a 'cross-site' request.",
        solution:
          "Ensure that the SameSite attribute is set to either 'lax' or ideally 'strict' for all cookies.",
        evidence: cookieHeader,
      });
    }
  }

  // 10036: Server / X-Powered-By header disclosure
  const poweredBy = findHeader(msg.responseHeaders, "x-powered-by");
  const serverHeader = findHeader(msg.responseHeaders, "server");
  if (poweredBy) {
    pushAlert(10036, {
      name: "Server Leaks Information via X-Powered-By HTTP Response Header",
      description:
        "The web/application server is leaking information via one or more 'X-Powered-By' HTTP response headers. Access to such information may facilitate attackers identifying other frameworks/components.",
      solution:
        "Ensure that your web server, application server, load balancer, etc. is configured to suppress 'X-Powered-By' headers.",
      evidence: `X-Powered-By: ${poweredBy}`,
    });
  } else if (serverHeader && /\d+\.\d+/.test(serverHeader)) {
    pushAlert(10036, {
      name: "Server Leaks Version Information via Server HTTP Response Header",
      description:
        "The web/application server is leaking version information via the 'Server' HTTP response header.",
      solution:
        "Configure the web server to omit version numbers from the Server response header.",
      evidence: `Server: ${serverHeader}`,
    });
  }

  // 10202: Absence of Anti-CSRF Tokens in POST forms
  if (isHtml) {
    const formMatches = msg.responseBody.match(/<form\b[\s\S]*?<\/form>/gi) || [];
    for (const formHtml of formMatches) {
      const isPostForm = /method\s*=\s*["']?post["']?/i.test(formHtml);
      if (isPostForm) {
        const hasToken = antiCsrfTokenNames.some((tok) =>
          new RegExp(`name\\s*=\\s*["']?${tok}["']?`, "i").test(formHtml)
        );
        if (!hasToken) {
          pushAlert(10202, {
            name: "Absence of Anti-CSRF Tokens",
            description:
              "No Anti-CSRF tokens were found in a HTML submission form. A cross-site request forgery is an attack that involves forcing a victim to send an HTTP request to a target destination without their knowledge or intent.",
            solution:
              "Phase: Architecture and Design. Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid.",
            evidence: formHtml.slice(0, 180).replace(/\s+/g, " "),
          });
          break;
        }
      }
    }
  }

  // 10027: Suspicious comments
  const commentMatches = msg.responseBody.match(/<!--[\s\S]*?-->/g) || [];
  for (const comment of commentMatches) {
    if (/(todo|fixme|password|secret|debug|internal|admin|api[_-]?key)/i.test(comment)) {
      pushAlert(10027, {
        name: "Information Disclosure - Suspicious Comments",
        description:
          "The response appears to contain suspicious comments which may help an attacker understand internal implementation details.",
        solution:
          "Remove all comments that return information that may help an attacker and fix any underlying problems they refer to.",
        evidence: comment.slice(0, 180),
      });
      break;
    }
  }

  return alerts;
}

export function applyAutoTags(
  msg: HttpMessageRecord,
  autoTagRules: AutoTagRule[]
): string[] {
  const tags = new Set(msg.tags);
  const headerBlock = msg.responseHeaders
    .map((h) => `${h.name}: ${h.value}`)
    .join("\n");

  for (const rule of autoTagRules) {
    if (!rule.enabled) continue;
    try {
      const re = new RegExp(rule.regex, "i");
      if (rule.location === "RESPONSE_BODY" && re.test(msg.responseBody)) {
        tags.add(rule.name);
      } else if (rule.location === "RESPONSE_HEADER" && re.test(headerBlock)) {
        tags.add(rule.name);
      } else if (rule.location === "REQUEST_URI" && re.test(msg.uri)) {
        tags.add(rule.name);
      }
    } catch {
      // Ignore malformed user regex
    }
  }
  return Array.from(tags);
}

export function extractParamsFromMessage(
  uri: string,
  requestHeaders: HttpHeaderEntry[],
  requestBody: string
): HttpParamEntry[] {
  const params: HttpParamEntry[] = [];
  try {
    const parsed = new URL(uri);
    parsed.searchParams.forEach((value, name) => {
      params.push({ name, value, type: "URL" });
    });
  } catch {
    // ignore invalid uri
  }

  const contentType = (findHeader(requestHeaders, "content-type") || "").toLowerCase();
  if (requestBody) {
    if (contentType.includes("application/json")) {
      try {
        const obj = JSON.parse(requestBody);
        if (obj && typeof obj === "object" && !Array.isArray(obj)) {
          for (const [k, v] of Object.entries(obj)) {
            params.push({
              name: k,
              value: typeof v === "string" ? v : JSON.stringify(v),
              type: "JSON",
            });
          }
        }
      } catch {
        // ignore invalid json
      }
    } else if (
      contentType.includes("application/x-www-form-urlencoded") ||
      (!contentType && requestBody.includes("="))
    ) {
      const search = new URLSearchParams(requestBody);
      search.forEach((value, name) => {
        params.push({ name, value, type: "FORM" });
      });
    }
  }

  const cookieHeader = findHeader(requestHeaders, "cookie");
  if (cookieHeader) {
    for (const pair of cookieHeader.split(";")) {
      const idx = pair.indexOf("=");
      if (idx > 0) {
        params.push({
          name: pair.slice(0, idx).trim(),
          value: pair.slice(idx + 1).trim(),
          type: "COOKIE",
        });
      }
    }
  }

  return params;
}

export function mergeDiscoveredParams(
  existing: DiscoveredParam[],
  msg: HttpMessageRecord,
  sessionTokenNames: string[],
  antiCsrfTokenNames: string[]
): DiscoveredParam[] {
  const map = new Map(existing.map((p) => [p.key, { ...p, sampleValues: [...p.sampleValues], flags: [...p.flags] }]));
  const site = msg.host;

  const setCookieValues = getAllHeaders(msg.responseHeaders, "set-cookie");
  const allParams: HttpParamEntry[] = [...msg.params];
  for (const sc of setCookieValues) {
    const firstPart = sc.split(";")[0] || "";
    const idx = firstPart.indexOf("=");
    if (idx > 0) {
      allParams.push({
        name: firstPart.slice(0, idx).trim(),
        value: firstPart.slice(idx + 1).trim(),
        type: "COOKIE",
      });
    }
  }

  for (const p of allParams) {
    const key = `${site}:${p.type}:${p.name}`;
    const flags: ("SESSION" | "ANTI_CSRF")[] = [];
    if (sessionTokenNames.some((s) => s.toLowerCase() === p.name.toLowerCase())) {
      flags.push("SESSION");
    }
    if (antiCsrfTokenNames.some((s) => s.toLowerCase() === p.name.toLowerCase())) {
      flags.push("ANTI_CSRF");
    }

    const current = map.get(key);
    if (current) {
      current.occurrences += 1;
      if (p.value && !current.sampleValues.includes(p.value) && current.sampleValues.length < 5) {
        current.sampleValues.push(p.value);
      }
      for (const f of flags) {
        if (!current.flags.includes(f)) current.flags.push(f);
      }
      map.set(key, current);
    } else {
      map.set(key, {
        key,
        site,
        name: p.name,
        type: p.type,
        occurrences: 1,
        sampleValues: p.value ? [p.value] : [],
        flags,
      });
    }
  }

  return Array.from(map.values()).sort((a, b) => b.occurrences - a.occurrences);
}

export function extractSessionsFromMessage(
  existing: HttpSessionEntry[],
  msg: HttpMessageRecord,
  sessionTokenNames: string[]
): HttpSessionEntry[] {
  const sessions = [...existing];
  const setCookies = getAllHeaders(msg.responseHeaders, "set-cookie");

  for (const sc of setCookies) {
    const firstPart = sc.split(";")[0] || "";
    const idx = firstPart.indexOf("=");
    if (idx <= 0) continue;
    const tokenName = firstPart.slice(0, idx).trim();
    const tokenValue = firstPart.slice(idx + 1).trim();
    if (!sessionTokenNames.some((s) => s.toLowerCase() === tokenName.toLowerCase())) {
      continue;
    }

    const found = sessions.find(
      (s) => s.site === msg.host && s.tokenName === tokenName && s.tokenValue === tokenValue
    );
    if (found) {
      found.messagesMatched += 1;
    } else {
      const siteCount = sessions.filter((s) => s.site === msg.host).length;
      sessions.push({
        id: `${msg.host}-${tokenName}-${sessions.length + 1}`,
        site: msg.host,
        name: `Session ${siteCount + 1}`,
        tokenName,
        tokenValue,
        messagesMatched: 1,
        active: siteCount === 0,
        createdAt: new Date().toISOString(),
      });
    }
  }

  return sessions;
}
