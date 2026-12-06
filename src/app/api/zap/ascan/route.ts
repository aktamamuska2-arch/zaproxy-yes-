import { NextRequest, NextResponse } from "next/server";
import { buildAlertId } from "@/lib/zap/passive-scanner";
import { executeHttpMessage } from "@/lib/zap/server-http";
import {
  HttpMessageRecord,
  ScanPolicy,
  ZapAlert,
} from "@/lib/zap/types";

interface TargetInput {
  uri: string;
  method: string;
  requestBody?: string;
}

const SQL_ERROR_PATTERNS = [
  /SQL syntax.*MySQL/i,
  /SQLITE_ERROR/i,
  /Warning.*mysql_/i,
  /PostgreSQL.*ERROR/i,
  /ORA-\d{5}/i,
  /Unclosed quotation mark after the character string/i,
];

function injectQueryParam(uri: string, paramName: string, payload: string): string {
  const parsed = new URL(uri);
  parsed.searchParams.set(paramName, payload);
  return parsed.toString();
}

function injectFormParam(body: string, paramName: string, payload: string): string {
  const params = new URLSearchParams(body);
  params.set(paramName, payload);
  return params.toString();
}

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const policy = body.policy as ScanPolicy;
    const targetUrls = (Array.isArray(body.targets) ? body.targets : []) as TargetInput[];
    const reqHost = req.headers.get("host");

    if (!policy || !Array.isArray(policy.rules)) {
      return NextResponse.json({ error: "Scan policy is required." }, { status: 400 });
    }
    if (targetUrls.length === 0) {
      return NextResponse.json(
        { error: "No target URLs provided for active scan." },
        { status: 400 }
      );
    }

    const enabledRules = policy.rules.filter((r) => r.threshold !== "OFF");
    const probeMessages: Omit<HttpMessageRecord, "id">[] = [];
    const raisedAlerts: Omit<ZapAlert, "historyId">[] = [];
    const seenAlerts = new Set<string>();
    const pluginStats: {
      pluginId: number;
      name: string;
      category: string;
      status: "COMPLETED";
      requests: number;
      alerts: number;
      durationMs: number;
    }[] = [];

    // Deduplicate targets by method+path+param keys
    const uniqueTargets = new Map<string, TargetInput>();
    for (const t of targetUrls.slice(0, 15)) {
      try {
        const u = new URL(t.uri);
        const key = `${t.method.toUpperCase()}:${u.origin}${u.pathname}:${Array.from(u.searchParams.keys()).join(",")}`;
        if (!uniqueTargets.has(key)) {
          uniqueTargets.set(key, t);
        }
      } catch {
        // skip
      }
    }

    const addAlert = (alert: Omit<ZapAlert, "historyId">) => {
      if (seenAlerts.has(alert.id)) return;
      seenAlerts.add(alert.id);
      raisedAlerts.push(alert);
    };

    for (const rule of enabledRules) {
      const ruleStart = Date.now();
      let ruleRequests = 0;
      let ruleAlerts = 0;

      for (const target of uniqueTargets.values()) {
        const parsed = new URL(target.uri);
        const queryParams = Array.from(parsed.searchParams.keys());
        const formParams =
          target.method.toUpperCase() === "POST" && target.requestBody
            ? Array.from(new URLSearchParams(target.requestBody).keys())
            : [];

        // 40018: SQL Injection
        if (rule.id === 40018) {
          const payload = "' OR '1'='1";
          for (const param of queryParams) {
            const probeUri = injectQueryParam(target.uri, param, payload);
            ruleRequests++;
            const msg = await executeHttpMessage({
              uri: probeUri,
              method: "GET",
              historyType: "SCANNER",
              requestHost: reqHost,
            });
            probeMessages.push(msg);
            const matchedPattern = SQL_ERROR_PATTERNS.find((re) => re.test(msg.responseBody));
            if (matchedPattern) {
              ruleAlerts++;
              addAlert({
                id: buildAlertId(40018, "GET", target.uri, param),
                pluginId: 40018,
                alertRef: "40018-1",
                name: "SQL Injection",
                risk: 3,
                confidence: 3,
                source: "ACTIVE",
                uri: target.uri,
                method: "GET",
                param,
                attack: payload,
                evidence: msg.responseBody.match(matchedPattern)?.[0] || "SQL syntax error",
                inputVector: `Query Parameter: ${param}`,
                description:
                  "SQL injection may be possible. The application returned a database syntax error when supplied with SQL metacharacters.",
                otherInfo: `Injected payload into query parameter '${param}' returned HTTP ${msg.statusCode}.`,
                solution:
                  "Use parameterized queries (prepared statements) or bind variables for all database access.",
                reference: "https://owasp.org/www-community/attacks/SQL_Injection",
                cweId: 89,
                wascId: 19,
                tags: {
                  "CWE-89": "https://cwe.mitre.org/data/definitions/89.html",
                  "OWASP_2021_A03": "https://owasp.org/Top10/A03_2021-Injection/",
                },
                timestamp: new Date().toISOString(),
              });
            }
          }
          for (const param of formParams) {
            const probeBody = injectFormParam(target.requestBody || "", param, payload);
            ruleRequests++;
            const msg = await executeHttpMessage({
              uri: target.uri,
              method: "POST",
              requestHeaders: [
                { name: "Content-Type", value: "application/x-www-form-urlencoded" },
              ],
              requestBody: probeBody,
              historyType: "SCANNER",
              requestHost: reqHost,
            });
            probeMessages.push(msg);
            const matchedPattern = SQL_ERROR_PATTERNS.find((re) => re.test(msg.responseBody));
            if (matchedPattern) {
              ruleAlerts++;
              addAlert({
                id: buildAlertId(40018, "POST", target.uri, param),
                pluginId: 40018,
                alertRef: "40018-2",
                name: "SQL Injection",
                risk: 3,
                confidence: 3,
                source: "ACTIVE",
                uri: target.uri,
                method: "POST",
                param,
                attack: payload,
                evidence: msg.responseBody.match(matchedPattern)?.[0] || "SQL syntax error",
                inputVector: `POST Form Parameter: ${param}`,
                description:
                  "SQL injection may be possible via POST form parameter submission.",
                otherInfo: `POST parameter '${param}' triggered a database error response.`,
                solution:
                  "Use parameterized queries and strict server-side input validation.",
                reference: "https://owasp.org/www-community/attacks/SQL_Injection",
                cweId: 89,
                wascId: 19,
                tags: {
                  "CWE-89": "https://cwe.mitre.org/data/definitions/89.html",
                  "OWASP_2021_A03": "https://owasp.org/Top10/A03_2021-Injection/",
                },
                timestamp: new Date().toISOString(),
              });
            }
          }
        }

        // 40012: Reflected XSS
        if (rule.id === 40012) {
          const payload = "<zapXssProbe>alert(1)</zapXssProbe>";
          for (const param of queryParams) {
            const probeUri = injectQueryParam(target.uri, param, payload);
            ruleRequests++;
            const msg = await executeHttpMessage({
              uri: probeUri,
              method: "GET",
              historyType: "SCANNER",
              requestHost: reqHost,
            });
            probeMessages.push(msg);
            if (
              msg.contentType.toLowerCase().includes("text/html") &&
              msg.responseBody.includes(payload)
            ) {
              ruleAlerts++;
              addAlert({
                id: buildAlertId(40012, "GET", target.uri, param),
                pluginId: 40012,
                alertRef: "40012-1",
                name: "Cross Site Scripting (Reflected)",
                risk: 3,
                confidence: 3,
                source: "ACTIVE",
                uri: target.uri,
                method: "GET",
                param,
                attack: payload,
                evidence: payload,
                inputVector: `Query Parameter: ${param}`,
                description:
                  "Cross-site Scripting (XSS) occurs when user-supplied input is reflected in an HTML response without proper output encoding.",
                otherInfo: `Unencoded tag probe reflected directly inside text/html response body.`,
                solution:
                  "Contextually encode all untrusted data before rendering in HTML, and enforce a strict Content-Security-Policy.",
                reference: "https://owasp.org/www-community/attacks/xss/",
                cweId: 79,
                wascId: 8,
                tags: {
                  "CWE-79": "https://cwe.mitre.org/data/definitions/79.html",
                  "OWASP_2021_A03": "https://owasp.org/Top10/A03_2021-Injection/",
                },
                timestamp: new Date().toISOString(),
              });
            }
          }
        }

        // 6: Path Traversal
        if (rule.id === 6) {
          const payload = "../../../../etc/passwd";
          for (const param of queryParams) {
            const probeUri = injectQueryParam(target.uri, param, payload);
            ruleRequests++;
            const msg = await executeHttpMessage({
              uri: probeUri,
              method: "GET",
              historyType: "SCANNER",
              requestHost: reqHost,
            });
            probeMessages.push(msg);
            if (/root:x:0:0:/i.test(msg.responseBody)) {
              ruleAlerts++;
              addAlert({
                id: buildAlertId(6, "GET", target.uri, param),
                pluginId: 6,
                alertRef: "6-1",
                name: "Path Traversal",
                risk: 3,
                confidence: 3,
                source: "ACTIVE",
                uri: target.uri,
                method: "GET",
                param,
                attack: payload,
                evidence: "root:x:0:0:root:/root",
                inputVector: `Query Parameter: ${param}`,
                description:
                  "The Path Traversal attack allows access to files and directories stored outside the web root folder.",
                otherInfo: `Response contained Unix passwd file signature after supplying '${payload}'.`,
                solution:
                  "Validate file identifiers against an allowlist and avoid passing user-controlled paths directly to file system APIs.",
                reference: "https://owasp.org/www-community/attacks/Path_Traversal",
                cweId: 22,
                wascId: 33,
                tags: {
                  "CWE-22": "https://cwe.mitre.org/data/definitions/22.html",
                  "OWASP_2021_A01": "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
                },
                timestamp: new Date().toISOString(),
              });
            }
          }
        }

        // 90019: Server Side Template Injection
        if (rule.id === 90019) {
          const payload = "{{7*7}}";
          for (const param of queryParams) {
            const probeUri = injectQueryParam(target.uri, param, payload);
            ruleRequests++;
            const msg = await executeHttpMessage({
              uri: probeUri,
              method: "GET",
              historyType: "SCANNER",
              requestHost: reqHost,
            });
            probeMessages.push(msg);
            if (msg.responseBody.includes("Template evaluated: 49")) {
              ruleAlerts++;
              addAlert({
                id: buildAlertId(90019, "GET", target.uri, param),
                pluginId: 90019,
                alertRef: "90019-1",
                name: "Server Side Code / Template Injection",
                risk: 3,
                confidence: 2,
                source: "ACTIVE",
                uri: target.uri,
                method: "GET",
                param,
                attack: payload,
                evidence: "Template evaluated: 49",
                inputVector: `Query Parameter: ${param}`,
                description:
                  "User input appears to be evaluated inside a server-side template expression.",
                otherInfo: `Arithmetic expression ${payload} evaluated to 49.`,
                solution:
                  "Avoid passing raw user input into template compilers; use logic-less templates or strict sandboxing.",
                reference: "https://owasp.org/www-project-web-security-testing-guide/",
                cweId: 94,
                wascId: 20,
                tags: {
                  "CWE-94": "https://cwe.mitre.org/data/definitions/94.html",
                },
                timestamp: new Date().toISOString(),
              });
            }
          }
        }

        // 20019: External Redirect probe on search/redirect endpoints
        if (rule.id === 20019 && parsed.pathname.includes("search")) {
          const payload = "https://example.org/zap-redirect-check";
          const probeUri = injectQueryParam(target.uri, "redirect", payload);
          ruleRequests++;
          const msg = await executeHttpMessage({
            uri: probeUri,
            method: "GET",
            historyType: "SCANNER",
            followRedirects: false,
            requestHost: reqHost,
          });
          probeMessages.push(msg);
          const loc = msg.responseHeaders.find((h) => h.name.toLowerCase() === "location")?.value;
          if (msg.statusCode >= 300 && msg.statusCode < 400 && loc?.startsWith("https://example.org")) {
            ruleAlerts++;
            addAlert({
              id: buildAlertId(20019, "GET", target.uri, "redirect"),
              pluginId: 20019,
              alertRef: "20019-1",
              name: "External Redirect",
              risk: 2,
              confidence: 3,
              source: "ACTIVE",
              uri: target.uri,
              method: "GET",
              param: "redirect",
              attack: payload,
              evidence: `Location: ${loc}`,
              inputVector: "Query Parameter: redirect",
              description:
                "The application accepts a user-controlled URL in the 'redirect' parameter and issues an unvalidated 3xx redirect.",
              otherInfo: `HTTP ${msg.statusCode} redirected directly to ${loc}.`,
              solution:
                "Validate redirect destinations against an allowlist of trusted relative paths or domains.",
              reference: "https://cwe.mitre.org/data/definitions/601.html",
              cweId: 601,
              wascId: 38,
              tags: {
                "CWE-601": "https://cwe.mitre.org/data/definitions/601.html",
              },
              timestamp: new Date().toISOString(),
            });
          }
        }
      }

      pluginStats.push({
        pluginId: rule.id,
        name: rule.name,
        category: rule.category,
        status: "COMPLETED",
        requests: ruleRequests,
        alerts: ruleAlerts,
        durationMs: Math.max(12, Date.now() - ruleStart),
      });
    }

    return NextResponse.json({
      requestsSent: probeMessages.length,
      alertsRaised: raisedAlerts.length,
      messages: probeMessages,
      alerts: raisedAlerts,
      pluginStats,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Active scan failed";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
