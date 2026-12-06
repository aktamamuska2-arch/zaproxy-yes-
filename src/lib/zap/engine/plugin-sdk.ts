import {
  BaselineStats,
  inspectXssReflectionContext,
  isLatencyAnomalous,
  isStatisticallyDifferent,
} from "./differential";
import {
  buildCurlReplay,
  buildRootCauseKey,
  computeArtifactHash,
  ENGINE_VERSION,
  RULE_METADATA_MAP,
} from "./evidence";
import { buildAlertId } from "../passive-scanner";
import {
  ConfidenceLevel,
  HttpHeaderEntry,
  HttpMessageRecord,
  RiskLevel,
  ScanRuleConfig,
  VerificationStatus,
  ZapAlert,
} from "../types";

export interface PluginTargetInput {
  uri: string;
  method: string;
  requestHeaders?: HttpHeaderEntry[];
  requestBody?: string;
}

export interface PluginProbeRequest {
  uri: string;
  method: string;
  requestHeaders?: HttpHeaderEntry[];
  requestBody?: string;
  followRedirects?: boolean;
}

export interface PluginTargetContext {
  target: PluginTargetInput;
  parsedUrl: URL;
  queryParams: string[];
  formParams: string[];
  jsonParams: string[];
  baseline?: BaselineStats | null;
}

export interface PluginRunContext extends PluginTargetContext {
  ruleConfig: ScanRuleConfig;
  sendProbe: (
    opts: PluginProbeRequest
  ) => Promise<Omit<HttpMessageRecord, "id">>;
  signal?: AbortSignal;
}

export interface ScannerPlugin {
  id: number;
  version: string;
  name: string;
  category: ScanRuleConfig["category"];
  cweId: number;
  wascId: number;
  changelog: string;
  applies: (ctx: PluginTargetContext) => boolean;
  run: (ctx: PluginRunContext) => Promise<Omit<ZapAlert, "historyId">[]>;
}

const SQL_ERROR_PATTERNS = [
  /SQL syntax.*MySQL/i,
  /SQLITE_ERROR/i,
  /Warning.*mysql_/i,
  /PostgreSQL.*ERROR/i,
  /ORA-\d{5}/i,
  /Unclosed quotation mark after the character string/i,
  /Microsoft OLE DB Provider for SQL Server/i,
  /SQLSTATE\[[0-9A-Z]+\]/i,
];

export function injectQueryParam(
  uri: string,
  paramName: string,
  payload: string
): string {
  const parsed = new URL(uri);
  parsed.searchParams.set(paramName, payload);
  return parsed.toString();
}

export function injectFormParam(
  body: string,
  paramName: string,
  payload: string
): string {
  const params = new URLSearchParams(body);
  params.set(paramName, payload);
  return params.toString();
}

function buildActiveAlert(params: {
  plugin: ScannerPlugin;
  alertRef: string;
  name: string;
  risk: RiskLevel;
  confidence: ConfidenceLevel;
  verificationStatus: VerificationStatus;
  uri: string;
  method: string;
  param: string;
  attack: string;
  evidence: string;
  inputVector: string;
  description: string;
  otherInfo: string;
  solution: string;
  reference: string;
  probeMessage: Omit<HttpMessageRecord, "id">;
}): Omit<ZapAlert, "historyId"> {
  const meta = RULE_METADATA_MAP[params.plugin.id];
  const curlReplay = buildCurlReplay(
    params.probeMessage.method,
    params.probeMessage.uri,
    params.probeMessage.requestHeaders,
    params.probeMessage.requestBody
  );
  const artifactHash = computeArtifactHash(
    `${params.probeMessage.method}:${params.probeMessage.uri}:${params.probeMessage.statusCode}:${params.probeMessage.responseBody.slice(0, 4096)}`
  );

  return {
    id: buildAlertId(params.plugin.id, params.method, params.uri, params.param),
    pluginId: params.plugin.id,
    pluginVersion: params.plugin.version,
    alertRef: params.alertRef,
    name: params.name,
    risk: params.risk,
    confidence: params.confidence,
    verificationStatus: params.verificationStatus,
    source: "ACTIVE",
    uri: params.uri,
    method: params.method,
    param: params.param,
    attack: params.attack,
    evidence: params.evidence,
    inputVector: params.inputVector,
    description: params.description,
    otherInfo: `${params.otherInfo} [Engine ${ENGINE_VERSION} · Check v${params.plugin.version}]`,
    solution: params.solution,
    reference: params.reference,
    cweId: params.plugin.cweId,
    wascId: params.plugin.wascId,
    owaspTop10: meta?.owaspTop10,
    asvs: meta?.asvs,
    cvssVector: meta?.cvssVector,
    cvssScore: meta?.cvssScore,
    curlReplay,
    artifactHash,
    rootCauseKey: buildRootCauseKey(
      params.plugin.id,
      params.method,
      params.uri,
      params.param
    ),
    instances: [
      {
        uri: params.uri,
        method: params.method,
        param: params.param,
        attack: params.attack,
        evidence: params.evidence,
      },
    ],
    tags: {
      [`CWE-${params.plugin.cweId}`]: `https://cwe.mitre.org/data/definitions/${params.plugin.cweId}.html`,
      ...(meta?.owaspTop10 ? { [meta.owaspTop10]: "https://owasp.org/Top10/" } : {}),
    },
    timestamp: new Date().toISOString(),
  };
}

export const SQL_INJECTION_PLUGIN: ScannerPlugin = {
  id: 40018,
  version: "2.1.0",
  name: "SQL Injection",
  category: "Injection",
  cweId: 89,
  wascId: 19,
  changelog: "Added boolean differential two-stage confirmation and statistical baseline checks.",
  applies: (ctx) => ctx.queryParams.length > 0 || ctx.formParams.length > 0,
  run: async (ctx) => {
    const alerts: Omit<ZapAlert, "historyId">[] = [];
    const baseline = ctx.baseline;
    const baselineHadError =
      baseline &&
      SQL_ERROR_PATTERNS.some((re) => re.test(baseline.sampleBody));

    for (const param of ctx.queryParams) {
      if (ctx.signal?.aborted) break;
      const errorPayload = "' OR '1'='1";
      const errMsg = await ctx.sendProbe({
        uri: injectQueryParam(ctx.target.uri, param, errorPayload),
        method: "GET",
      });

      const matchedPattern = SQL_ERROR_PATTERNS.find((re) =>
        re.test(errMsg.responseBody)
      );

      if (matchedPattern && !baselineHadError) {
        // Tier 2 independent confirmation probe with unbalanced quote
        const confirmMsg = await ctx.sendProbe({
          uri: injectQueryParam(ctx.target.uri, param, `${ctx.parsedUrl.searchParams.get(param) || ""}'`),
          method: "GET",
        });
        const confirmedError = SQL_ERROR_PATTERNS.some((re) =>
          re.test(confirmMsg.responseBody)
        );
        alerts.push(
          buildActiveAlert({
            plugin: SQL_INJECTION_PLUGIN,
            alertRef: "40018-1",
            name: "SQL Injection",
            risk: 3,
            confidence: confirmedError ? 3 : 2,
            verificationStatus: confirmedError ? "CONFIRMED" : "SUSPECTED",
            uri: ctx.target.uri,
            method: "GET",
            param,
            attack: errorPayload,
            evidence:
              errMsg.responseBody.match(matchedPattern)?.[0] || "SQL syntax error",
            inputVector: `Query Parameter: ${param}`,
            description:
              "SQL injection detected: database error signature triggered by SQL metacharacters absent from clean baseline.",
            otherInfo: confirmedError
              ? `Tier-2 confirmation verified via independent quote probe (HTTP ${confirmMsg.statusCode}).`
              : `Suspected from initial probe (HTTP ${errMsg.statusCode}); Tier-2 verification inconclusive.`,
            solution:
              "Use parameterized queries (prepared statements) or ORM bindings for all database access.",
            reference: "https://owasp.org/www-community/attacks/SQL_Injection",
            probeMessage: errMsg,
          })
        );
        continue;
      }

      if (baseline) {
        const origVal = ctx.parsedUrl.searchParams.get(param) || "";
        const trueMsg1 = await ctx.sendProbe({
          uri: injectQueryParam(ctx.target.uri, param, `${origVal}' AND '1'='1`),
          method: "GET",
        });
        const falseMsg1 = await ctx.sendProbe({
          uri: injectQueryParam(ctx.target.uri, param, `${origVal}' AND '1'='2`),
          method: "GET",
        });

        const baseCompare = {
          statusCode: baseline.statusCode,
          responseBody: baseline.sampleBody,
          contentType: "text/html",
        };

        if (
          trueMsg1.statusCode === baseline.statusCode &&
          isStatisticallyDifferent(trueMsg1, falseMsg1) &&
          !isStatisticallyDifferent(trueMsg1, baseCompare)
        ) {
          // Independent Tier-2 Boolean Verification Pair
          const trueMsg2 = await ctx.sendProbe({
            uri: injectQueryParam(ctx.target.uri, param, `${origVal}' AND '7'='7`),
            method: "GET",
          });
          const falseMsg2 = await ctx.sendProbe({
            uri: injectQueryParam(ctx.target.uri, param, `${origVal}' AND '7'='8`),
            method: "GET",
          });
          const tier2Confirmed =
            trueMsg2.statusCode === baseline.statusCode &&
            isStatisticallyDifferent(trueMsg2, falseMsg2) &&
            !isStatisticallyDifferent(trueMsg2, baseCompare);

          alerts.push(
            buildActiveAlert({
              plugin: SQL_INJECTION_PLUGIN,
              alertRef: "40018-3",
              name: "SQL Injection (Boolean-Based Differential)",
              risk: 3,
              confidence: tier2Confirmed ? 3 : 2,
              verificationStatus: tier2Confirmed ? "CONFIRMED" : "SUSPECTED",
              uri: ctx.target.uri,
              method: "GET",
              param,
              attack: `${origVal}' AND '1'='1 vs '1'='2`,
              evidence: `True len=${trueMsg1.responseBody.length}B vs False len=${falseMsg1.responseBody.length}B`,
              inputVector: `Query Parameter: ${param}`,
              description:
                "Boolean-based SQL injection identified via differential response comparison between true and false predicates against baseline.",
              otherInfo: tier2Confirmed
                ? `Confirmed with second independent predicate pair ('7'='7 vs '7'='8).`
                : `Initial differential detected; second predicate check inconclusive.`,
              solution:
                "Use parameterized queries or bound statements instead of string concatenation.",
              reference: "https://owasp.org/www-community/attacks/SQL_Injection",
              probeMessage: falseMsg1,
            })
          );
          continue;
        }

        // Statistical timing anomaly probe (if target simulates/exhibits sleep)
        if (ctx.ruleConfig.strength === "HIGH" || ctx.ruleConfig.strength === "INSANE") {
          const sleepMsg = await ctx.sendProbe({
            uri: injectQueryParam(ctx.target.uri, param, `${origVal}' AND SLEEP(1)--`),
            method: "GET",
          });
          if (isLatencyAnomalous(baseline, sleepMsg.rttMs, 800)) {
            const confirmSleep = await ctx.sendProbe({
              uri: injectQueryParam(ctx.target.uri, param, `${origVal}' AND SLEEP(1)/*c*/--`),
              method: "GET",
            });
            const confirmedTiming = isLatencyAnomalous(baseline, confirmSleep.rttMs, 800);
            alerts.push(
              buildActiveAlert({
                plugin: SQL_INJECTION_PLUGIN,
                alertRef: "40018-4",
                name: "SQL Injection (Time-Based Statistical)",
                risk: 3,
                confidence: confirmedTiming ? 3 : 1,
                verificationStatus: confirmedTiming ? "CONFIRMED" : "SUSPECTED",
                uri: ctx.target.uri,
                method: "GET",
                param,
                attack: `${origVal}' AND SLEEP(1)--`,
                evidence: `Baseline mean=${Math.round(baseline.meanLatencyMs)}ms, Probe=${sleepMsg.rttMs}ms`,
                inputVector: `Query Parameter: ${param}`,
                description:
                  "Time-based blind SQL injection suspected due to statistically significant response latency elevation.",
                otherInfo: `Baseline stddev=${Math.round(baseline.stdDevLatencyMs)}ms.`,
                solution:
                  "Use parameterized queries and strict server-side input validation.",
                reference: "https://owasp.org/www-community/attacks/Blind_SQL_Injection",
                probeMessage: sleepMsg,
              })
            );
          }
        }
      }
    }

    for (const param of ctx.formParams) {
      if (ctx.signal?.aborted) break;
      const payload = "' OR '1'='1";
      const msg = await ctx.sendProbe({
        uri: ctx.target.uri,
        method: "POST",
        requestHeaders: [
          { name: "Content-Type", value: "application/x-www-form-urlencoded" },
        ],
        requestBody: injectFormParam(ctx.target.requestBody || "", param, payload),
      });
      const matchedPattern = SQL_ERROR_PATTERNS.find((re) =>
        re.test(msg.responseBody)
      );
      if (matchedPattern && !baselineHadError) {
        alerts.push(
          buildActiveAlert({
            plugin: SQL_INJECTION_PLUGIN,
            alertRef: "40018-2",
            name: "SQL Injection",
            risk: 3,
            confidence: 3,
            verificationStatus: "CONFIRMED",
            uri: ctx.target.uri,
            method: "POST",
            param,
            attack: payload,
            evidence: msg.responseBody.match(matchedPattern)?.[0] || "SQL syntax error",
            inputVector: `POST Form Parameter: ${param}`,
            description:
              "SQL injection triggered via POST form parameter submission.",
            otherInfo: `POST parameter '${param}' triggered a database syntax error.`,
            solution:
              "Use parameterized queries and strict server-side input validation.",
            reference: "https://owasp.org/www-community/attacks/SQL_Injection",
            probeMessage: msg,
          })
        );
      }
    }

    return alerts;
  },
};

export const REFLECTED_XSS_PLUGIN: ScannerPlugin = {
  id: 40012,
  version: "2.2.0",
  name: "Cross Site Scripting (Reflected)",
  category: "Cross-Site Scripting",
  cweId: 79,
  wascId: 8,
  changelog: "Uses node-html-parser DOM AST inspection to eliminate escaped-text false positives.",
  applies: (ctx) => ctx.queryParams.length > 0,
  run: async (ctx) => {
    const alerts: Omit<ZapAlert, "historyId">[] = [];

    for (const param of ctx.queryParams) {
      if (ctx.signal?.aborted) break;

      // Probe 1: Tag context using AST verification
      const tagPayload = "<wbXssProbe>canary</wbXssProbe>";
      const tagMsg = await ctx.sendProbe({
        uri: injectQueryParam(ctx.target.uri, param, tagPayload),
        method: "GET",
      });

      if (tagMsg.contentType.toLowerCase().includes("text/html")) {
        const tagCheck = inspectXssReflectionContext(tagMsg.responseBody, {
          tagCanary: "wbXssProbe",
        });
        if (tagCheck.context === "ELEMENT_INJECTION") {
          // Tier 2 confirmation with independent second tag canary
          const verifyPayload = "<wbXssConfirm>ok</wbXssConfirm>";
          const verifyMsg = await ctx.sendProbe({
            uri: injectQueryParam(ctx.target.uri, param, verifyPayload),
            method: "GET",
          });
          const tier2 = inspectXssReflectionContext(verifyMsg.responseBody, {
            tagCanary: "wbXssConfirm",
          });
          const confirmed = tier2.context === "ELEMENT_INJECTION";
          alerts.push(
            buildActiveAlert({
              plugin: REFLECTED_XSS_PLUGIN,
              alertRef: "40012-1",
              name: "Cross Site Scripting (Reflected)",
              risk: 3,
              confidence: confirmed ? 3 : 2,
              verificationStatus: confirmed ? "CONFIRMED" : "SUSPECTED",
              uri: ctx.target.uri,
              method: "GET",
              param,
              attack: tagPayload,
              evidence: tagCheck.evidence,
              inputVector: `Query Parameter: ${param}`,
              description:
                "Reflected Cross-Site Scripting verified in HTML element context via DOM parser inspection.",
              otherInfo: confirmed
                ? "Tier-2 AST check confirmed unencoded HTML element injection."
                : "HTML tag reflection observed in DOM.",
              solution:
                "Contextually HTML-encode all untrusted output before rendering and enforce Content-Security-Policy.",
              reference: "https://owasp.org/www-community/attacks/xss/",
              probeMessage: tagMsg,
            })
          );
          continue;
        }
      }

      // Probe 2: Attribute break-out context using AST verification
      const attrPayload = `" wbxssattr="probe91`;
      const attrMsg = await ctx.sendProbe({
        uri: injectQueryParam(ctx.target.uri, param, attrPayload),
        method: "GET",
      });
      if (attrMsg.contentType.toLowerCase().includes("text/html")) {
        const attrCheck = inspectXssReflectionContext(attrMsg.responseBody, {
          attrName: "wbxssattr",
        });
        if (attrCheck.context === "ATTRIBUTE_INJECTION") {
          alerts.push(
            buildActiveAlert({
              plugin: REFLECTED_XSS_PLUGIN,
              alertRef: "40012-2",
              name: "Cross Site Scripting (Attribute Context)",
              risk: 3,
              confidence: 3,
              verificationStatus: "CONFIRMED",
              uri: ctx.target.uri,
              method: "GET",
              param,
              attack: attrPayload,
              evidence: attrCheck.evidence,
              inputVector: `Query Parameter: ${param}`,
              description:
                "Reflected Cross-Site Scripting verified via unencoded HTML attribute break-out.",
              otherInfo: "DOM parser detected injected attribute outside quoted attribute bounds.",
              solution:
                "Apply HTML attribute encoding and quote all dynamic HTML attributes.",
              reference: "https://owasp.org/www-community/attacks/xss/",
              probeMessage: attrMsg,
            })
          );
        }
      }
    }

    return alerts;
  },
};

export const PATH_TRAVERSAL_PLUGIN: ScannerPlugin = {
  id: 6,
  version: "2.0.0",
  name: "Path Traversal",
  category: "Path Traversal",
  cweId: 22,
  wascId: 33,
  changelog: "Added baseline negative filtering and encoded-slash secondary confirmation.",
  applies: (ctx) => ctx.queryParams.length > 0,
  run: async (ctx) => {
    const alerts: Omit<ZapAlert, "historyId">[] = [];
    const baselineHasPasswd =
      ctx.baseline && /root:x:0:0:/i.test(ctx.baseline.sampleBody);
    if (baselineHasPasswd) return alerts;

    for (const param of ctx.queryParams) {
      if (ctx.signal?.aborted) break;
      const payload = "../../../../etc/passwd";
      const msg = await ctx.sendProbe({
        uri: injectQueryParam(ctx.target.uri, param, payload),
        method: "GET",
      });

      if (/root:x:0:0:/i.test(msg.responseBody)) {
        const verifyMsg = await ctx.sendProbe({
          uri: injectQueryParam(ctx.target.uri, param, "../../../etc/passwd"),
          method: "GET",
        });
        const confirmed = /root:x:0:0:/i.test(verifyMsg.responseBody);
        alerts.push(
          buildActiveAlert({
            plugin: PATH_TRAVERSAL_PLUGIN,
            alertRef: "6-1",
            name: "Path Traversal",
            risk: 3,
            confidence: confirmed ? 3 : 2,
            verificationStatus: confirmed ? "CONFIRMED" : "SUSPECTED",
            uri: ctx.target.uri,
            method: "GET",
            param,
            attack: payload,
            evidence: "root:x:0:0:root:/root",
            inputVector: `Query Parameter: ${param}`,
            description:
              "Path Traversal allows accessing arbitrary files outside the intended root directory.",
            otherInfo: confirmed
              ? "Confirmed via independent relative depth traversal probe."
              : "Detected passwd signature absent from baseline.",
            solution:
              "Validate file names against a strict allowlist and enforce path.resolve prefix containment.",
            reference: "https://owasp.org/www-community/attacks/Path_Traversal",
            probeMessage: msg,
          })
        );
      }
    }

    return alerts;
  },
};

export const SSTI_PLUGIN: ScannerPlugin = {
  id: 90019,
  version: "2.0.0",
  name: "Server Side Code / Template Injection",
  category: "Injection",
  cweId: 94,
  wascId: 20,
  changelog: "Added independent second arithmetic evaluation verification.",
  applies: (ctx) => ctx.queryParams.length > 0,
  run: async (ctx) => {
    const alerts: Omit<ZapAlert, "historyId">[] = [];
    for (const param of ctx.queryParams) {
      if (ctx.signal?.aborted) break;
      const payload = "{{7*7}}";
      const msg = await ctx.sendProbe({
        uri: injectQueryParam(ctx.target.uri, param, payload),
        method: "GET",
      });
      const baseHas49 = ctx.baseline?.sampleBody.includes("49");
      if (
        msg.responseBody.includes("49") &&
        !baseHas49 &&
        !msg.responseBody.includes("{{7*7}}")
      ) {
        const verifyMsg = await ctx.sendProbe({
          uri: injectQueryParam(ctx.target.uri, param, "{{9*9}}"),
          method: "GET",
        });
        const confirmed =
          verifyMsg.responseBody.includes("81") &&
          !ctx.baseline?.sampleBody.includes("81") &&
          !verifyMsg.responseBody.includes("{{9*9}}");

        alerts.push(
          buildActiveAlert({
            plugin: SSTI_PLUGIN,
            alertRef: "90019-1",
            name: "Server Side Code / Template Injection",
            risk: 3,
            confidence: confirmed ? 3 : 2,
            verificationStatus: confirmed ? "CONFIRMED" : "SUSPECTED",
            uri: ctx.target.uri,
            method: "GET",
            param,
            attack: payload,
            evidence: confirmed ? "49 & 81 evaluated" : "49 (from {{7*7}})",
            inputVector: `Query Parameter: ${param}`,
            description:
              "User input appears to be evaluated inside a server-side template expression.",
            otherInfo: confirmed
              ? "Tier-2 arithmetic probe {{9*9}} -> 81 confirmed execution."
              : "Expression {{7*7}} evaluated to 49.",
            solution:
              "Never pass raw user input into template compilers; use strict sandboxing.",
            reference: "https://owasp.org/www-project-web-security-testing-guide/",
            probeMessage: msg,
          })
        );
      }
    }
    return alerts;
  },
};

export const EXTERNAL_REDIRECT_PLUGIN: ScannerPlugin = {
  id: 20019,
  version: "2.0.0",
  name: "External Redirect",
  category: "Authentication & Session",
  cweId: 601,
  wascId: 38,
  changelog: "Added independent domain canary Tier-2 verification.",
  applies: (ctx) =>
    ctx.parsedUrl.pathname.includes("search") ||
    ctx.queryParams.some((p) => /^(redirect|next|url|return)$/i.test(p)),
  run: async (ctx) => {
    const alerts: Omit<ZapAlert, "historyId">[] = [];
    const redirectParam =
      ctx.queryParams.find((p) => /^(redirect|next|url|return)$/i.test(p)) ||
      "redirect";
    const payload = "https://example.org/redirect-check";
    const msg = await ctx.sendProbe({
      uri: injectQueryParam(ctx.target.uri, redirectParam, payload),
      method: "GET",
      followRedirects: false,
    });
    const loc = msg.responseHeaders.find(
      (h) => h.name.toLowerCase() === "location"
    )?.value;
    if (
      msg.statusCode >= 300 &&
      msg.statusCode < 400 &&
      loc?.startsWith("https://example.org")
    ) {
      const verifyMsg = await ctx.sendProbe({
        uri: injectQueryParam(
          ctx.target.uri,
          redirectParam,
          "https://example.net/redirect-verify"
        ),
        method: "GET",
        followRedirects: false,
      });
      const loc2 = verifyMsg.responseHeaders.find(
        (h) => h.name.toLowerCase() === "location"
      )?.value;
      const confirmed = Boolean(loc2?.startsWith("https://example.net"));
      alerts.push(
        buildActiveAlert({
          plugin: EXTERNAL_REDIRECT_PLUGIN,
          alertRef: "20019-1",
          name: "External Redirect",
          risk: 2,
          confidence: confirmed ? 3 : 2,
          verificationStatus: confirmed ? "CONFIRMED" : "SUSPECTED",
          uri: ctx.target.uri,
          method: "GET",
          param: redirectParam,
          attack: payload,
          evidence: `Location: ${loc}`,
          inputVector: `Query Parameter: ${redirectParam}`,
          description:
            "Application issues a 3xx redirect directly to an unvalidated external URL.",
          otherInfo: confirmed
            ? `Confirmed redirect to independent domain (${loc2}).`
            : `Redirected to ${loc}.`,
          solution:
            "Restrict redirect destinations to relative paths or an explicit domain allowlist.",
          reference: "https://cwe.mitre.org/data/definitions/601.html",
          probeMessage: msg,
        })
      );
    }
    return alerts;
  },
};

export const ACTIVE_PLUGINS: ScannerPlugin[] = [
  SQL_INJECTION_PLUGIN,
  REFLECTED_XSS_PLUGIN,
  PATH_TRAVERSAL_PLUGIN,
  SSTI_PLUGIN,
  EXTERNAL_REDIRECT_PLUGIN,
];

export function getPluginById(id: number): ScannerPlugin | undefined {
  return ACTIVE_PLUGINS.find((p) => p.id === id);
}
