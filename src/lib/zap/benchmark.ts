import {
  BenchmarkCaseOutcome,
  BenchmarkCategoryMetrics,
  BenchmarkScorecard,
} from "./types";
import { ENGINE_VERSION } from "./engine/evidence";

export interface BenchmarkCaseDefinition {
  id: string;
  title: string;
  cweId: number;
  category: string;
  expectedVulnerable: boolean;
  mode: "ACTIVE" | "PASSIVE";
  pluginId: number;
  pathWithQuery: string;
}

export const BENCHMARK_CORPUS: BenchmarkCaseDefinition[] = [
  {
    id: "sqli-error-tp",
    title: "SQL Injection (MySQL Error-Based)",
    cweId: 89,
    category: "SQL Injection",
    expectedVulnerable: true,
    mode: "ACTIVE",
    pluginId: 40018,
    pathWithQuery: "/api/demo-target/benchmark/sqli-error-tp?id=1",
  },
  {
    id: "sqli-error-tn",
    title: "SQL Injection Negative Control (Parameterized Numeric Query)",
    cweId: 89,
    category: "SQL Injection",
    expectedVulnerable: false,
    mode: "ACTIVE",
    pluginId: 40018,
    pathWithQuery: "/api/demo-target/benchmark/sqli-error-tn?id=1",
  },
  {
    id: "sqli-boolean-tp",
    title: "SQL Injection (Boolean Differential)",
    cweId: 89,
    category: "SQL Injection",
    expectedVulnerable: true,
    mode: "ACTIVE",
    pluginId: 40018,
    pathWithQuery: "/api/demo-target/benchmark/sqli-boolean-tp?item=1",
  },
  {
    id: "sqli-boolean-tn",
    title: "SQL Injection Negative Control (Constant Static Catalog)",
    cweId: 89,
    category: "SQL Injection",
    expectedVulnerable: false,
    mode: "ACTIVE",
    pluginId: 40018,
    pathWithQuery: "/api/demo-target/benchmark/sqli-boolean-tn?item=1",
  },
  {
    id: "xss-body-tp",
    title: "Reflected XSS (Unencoded HTML Body)",
    cweId: 79,
    category: "Cross-Site Scripting",
    expectedVulnerable: true,
    mode: "ACTIVE",
    pluginId: 40012,
    pathWithQuery: "/api/demo-target/benchmark/xss-body-tp?q=hello",
  },
  {
    id: "xss-attr-tp",
    title: "Reflected XSS (Unquoted Attribute Break-Out)",
    cweId: 79,
    category: "Cross-Site Scripting",
    expectedVulnerable: true,
    mode: "ACTIVE",
    pluginId: 40012,
    pathWithQuery: "/api/demo-target/benchmark/xss-attr-tp?name=alice",
  },
  {
    id: "xss-escaped-tn",
    title: "XSS Negative Control (Entity-Encoded HTML Output)",
    cweId: 79,
    category: "Cross-Site Scripting",
    expectedVulnerable: false,
    mode: "ACTIVE",
    pluginId: 40012,
    pathWithQuery: "/api/demo-target/benchmark/xss-escaped-tn?q=hello",
  },
  {
    id: "traversal-tp",
    title: "Path Traversal (Unvalidated File Read)",
    cweId: 22,
    category: "Path Traversal",
    expectedVulnerable: true,
    mode: "ACTIVE",
    pluginId: 6,
    pathWithQuery: "/api/demo-target/benchmark/traversal-tp?file=readme.txt",
  },
  {
    id: "traversal-safe-tn",
    title: "Path Traversal Negative Control (Allowlisted Basename)",
    cweId: 22,
    category: "Path Traversal",
    expectedVulnerable: false,
    mode: "ACTIVE",
    pluginId: 6,
    pathWithQuery: "/api/demo-target/benchmark/traversal-safe-tn?file=readme.txt",
  },
  {
    id: "ssti-tp",
    title: "Server-Side Template Injection (Arithmetic Eval)",
    cweId: 94,
    category: "Template Injection",
    expectedVulnerable: true,
    mode: "ACTIVE",
    pluginId: 90019,
    pathWithQuery: "/api/demo-target/benchmark/ssti-tp?tpl=welcome",
  },
  {
    id: "ssti-safe-tn",
    title: "SSTI Negative Control (Literal String Escaped)",
    cweId: 94,
    category: "Template Injection",
    expectedVulnerable: false,
    mode: "ACTIVE",
    pluginId: 90019,
    pathWithQuery: "/api/demo-target/benchmark/ssti-safe-tn?tpl=welcome",
  },
  {
    id: "redirect-tp",
    title: "Open Redirect (Unvalidated Location Header)",
    cweId: 601,
    category: "Open Redirect",
    expectedVulnerable: true,
    mode: "ACTIVE",
    pluginId: 20019,
    pathWithQuery: "/api/demo-target/benchmark/redirect-tp?next=/home",
  },
  {
    id: "redirect-safe-tn",
    title: "Open Redirect Negative Control (Same-Origin Path Check)",
    cweId: 601,
    category: "Open Redirect",
    expectedVulnerable: false,
    mode: "ACTIVE",
    pluginId: 20019,
    pathWithQuery: "/api/demo-target/benchmark/redirect-safe-tn?next=/home",
  },
  {
    id: "headers-weak-tp",
    title: "Missing CSP Security Header",
    cweId: 693,
    category: "Security Headers",
    expectedVulnerable: true,
    mode: "PASSIVE",
    pluginId: 10038,
    pathWithQuery: "/api/demo-target/benchmark/headers-weak-tp",
  },
  {
    id: "headers-hardened-tn",
    title: "Security Headers Negative Control (Hardened Policy)",
    cweId: 693,
    category: "Security Headers",
    expectedVulnerable: false,
    mode: "PASSIVE",
    pluginId: 10038,
    pathWithQuery: "/api/demo-target/benchmark/headers-hardened-tn",
  },
];

function safeDiv(num: number, den: number, fallback = 0): number {
  return den === 0 ? fallback : Number((num / den).toFixed(4));
}

export function classifyOutcome(
  expectedVulnerable: boolean,
  detected: boolean
): "TP" | "FP" | "TN" | "FN" {
  if (expectedVulnerable && detected) return "TP";
  if (!expectedVulnerable && detected) return "FP";
  if (!expectedVulnerable && !detected) return "TN";
  return "FN";
}

export function computeBenchmarkScorecard(
  cases: BenchmarkCaseOutcome[],
  correlationId: string
): BenchmarkScorecard {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  let totalRequests = 0;
  let totalDurationMs = 0;

  const byCat = new Map<string, BenchmarkCaseOutcome[]>();
  for (const c of cases) {
    if (c.classification === "TP") tp++;
    else if (c.classification === "FP") fp++;
    else if (c.classification === "TN") tn++;
    else fn++;

    totalRequests += c.requestsUsed;
    totalDurationMs += c.durationMs;

    const list = byCat.get(c.category) || [];
    list.push(c);
    byCat.set(c.category, list);
  }

  const precision = safeDiv(tp, tp + fp, tp === 0 && fn === 0 ? 1 : 0);
  const recall = safeDiv(tp, tp + fn, 0);
  const fpr = safeDiv(fp, fp + tn, 0);
  const f1 = safeDiv(2 * precision * recall, precision + recall, 0);
  const owaspScore = Number((recall - fpr).toFixed(4));

  const categories: BenchmarkCategoryMetrics[] = Array.from(byCat.entries()).map(
    ([category, list]) => {
      const cTp = list.filter((x) => x.classification === "TP").length;
      const cFp = list.filter((x) => x.classification === "FP").length;
      const cTn = list.filter((x) => x.classification === "TN").length;
      const cFn = list.filter((x) => x.classification === "FN").length;
      const cPrec = safeDiv(cTp, cTp + cFp, cTp === 0 && cFn === 0 ? 1 : 0);
      const cRec = safeDiv(cTp, cTp + cFn, 0);
      const cFpr = safeDiv(cFp, cFp + cTn, 0);
      const cF1 = safeDiv(2 * cPrec * cRec, cPrec + cRec, 0);
      return {
        category,
        cweId: list[0].cweId,
        tp: cTp,
        fp: cFp,
        tn: cTn,
        fn: cFn,
        precision: cPrec,
        recall: cRec,
        fpr: cFpr,
        f1: cF1,
        owaspScore: Number((cRec - cFpr).toFixed(4)),
      };
    }
  );

  const gatePassed = precision >= 0.9 && recall >= 0.9 && owaspScore >= 0.85;
  const gateDetails = gatePassed
    ? `Regression gate PASSED (Precision ${(precision * 100).toFixed(1)}%, Recall ${(recall * 100).toFixed(1)}%, OWASP Score ${(owaspScore * 100).toFixed(1)}%).`
    : `Regression gate FAILED (Requires Precision >= 90%, Recall >= 90%, OWASP Score >= 85%).`;

  return {
    runAt: new Date().toISOString(),
    correlationId,
    engineVersion: ENGINE_VERSION,
    totalCases: cases.length,
    tp,
    fp,
    tn,
    fn,
    precision,
    recall,
    fpr,
    f1,
    owaspScore,
    totalDurationMs,
    totalRequests,
    requestsPerFinding: Number((totalRequests / Math.max(1, tp + fp)).toFixed(2)),
    gatePassed,
    gateDetails,
    categories,
    cases,
  };
}
