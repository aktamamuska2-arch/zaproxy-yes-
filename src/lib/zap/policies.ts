import {
  AutoTagRule,
  ContextConfig,
  PassiveRuleConfig,
  ScanPolicy,
  ScanRuleConfig,
} from "./types";

const BASE_ACTIVE_RULES: Omit<ScanRuleConfig, "threshold" | "strength">[] = [
  {
    id: 40018,
    name: "SQL Injection",
    category: "Injection",
    cweId: 89,
    wascId: 19,
    description:
      "Probes query, form, and JSON input vectors for SQL syntax errors and boolean/time-based anomalies.",
  },
  {
    id: 40012,
    name: "Cross Site Scripting (Reflected)",
    category: "Cross-Site Scripting",
    cweId: 79,
    wascId: 8,
    description:
      "Injects benign HTML/script canary payloads and inspects unencoded reflection in response bodies.",
  },
  {
    id: 6,
    name: "Path Traversal",
    category: "Path Traversal",
    cweId: 22,
    wascId: 33,
    description:
      "Tests path and file parameters with traversal sequences to detect unauthorized file system disclosure.",
  },
  {
    id: 90020,
    name: "Remote OS Command Injection",
    category: "Injection",
    cweId: 78,
    wascId: 31,
    description:
      "Tests parameter boundaries for OS shell command execution markers and error traces.",
  },
  {
    id: 10045,
    name: "Source Code Disclosure - /WEB-INF or .env",
    category: "Server Configuration",
    cweId: 541,
    wascId: 34,
    description:
      "Checks exposed configuration artifacts, environment files, and source metadata endpoints.",
  },
  {
    id: 40003,
    name: "CRLF Injection",
    category: "Injection",
    cweId: 113,
    wascId: 25,
    description:
      "Attempts carriage-return line-feed injection into HTTP response headers.",
  },
  {
    id: 20019,
    name: "External Redirect",
    category: "Authentication & Session",
    cweId: 601,
    wascId: 38,
    description:
      "Verifies redirect parameters (next, url, redirect) against unvalidated external Location headers.",
  },
  {
    id: 90019,
    name: "Server Side Code / Template Injection",
    category: "Injection",
    cweId: 94,
    wascId: 20,
    description:
      "Injects template expressions such as {{7*7}} and checks for server-side evaluation.",
  },
];

export const DEFAULT_SCAN_POLICIES: ScanPolicy[] = [
  {
    id: "default-policy",
    name: "Default Policy",
    description:
      "Balanced active scan policy derived from ZAP Default Policy.policy (Medium threshold, Medium attack strength).",
    defaultThreshold: "MEDIUM",
    defaultStrength: "MEDIUM",
    rules: BASE_ACTIVE_RULES.map((rule) => ({
      ...rule,
      threshold: "MEDIUM",
      strength: "MEDIUM",
    })),
  },
  {
    id: "api-minimal",
    name: "API-Minimal",
    description:
      "Targeted policy for JSON/REST APIs emphasizing injection and server configuration checks.",
    defaultThreshold: "MEDIUM",
    defaultStrength: "LOW",
    rules: BASE_ACTIVE_RULES.map((rule) => ({
      ...rule,
      threshold:
        rule.category === "Cross-Site Scripting" ? "LOW" : "MEDIUM",
      strength: rule.category === "Injection" ? "MEDIUM" : "LOW",
    })),
  },
  {
    id: "st-low-th-med",
    name: "St-Low-Th-Med",
    description:
      "Low attack strength with Medium reporting threshold for fast CI/CD baseline verification.",
    defaultThreshold: "MEDIUM",
    defaultStrength: "LOW",
    rules: BASE_ACTIVE_RULES.map((rule) => ({
      ...rule,
      threshold: "MEDIUM",
      strength: "LOW",
    })),
  },
  {
    id: "st-high-th-high",
    name: "St-High-Th-High",
    description:
      "High attack strength and strict High confidence threshold for deep pre-release assessment.",
    defaultThreshold: "HIGH",
    defaultStrength: "HIGH",
    rules: BASE_ACTIVE_RULES.map((rule) => ({
      ...rule,
      threshold: "HIGH",
      strength: "HIGH",
    })),
  },
];

export const DEFAULT_PASSIVE_RULES: PassiveRuleConfig[] = [
  {
    id: 10038,
    name: "Content Security Policy (CSP) Header Not Set",
    enabled: true,
    risk: 2,
    cweId: 693,
    wascId: 15,
    description:
      "Flags HTML responses lacking a Content-Security-Policy header or containing unsafe directives.",
  },
  {
    id: 10020,
    name: "Missing Anti-clickjacking Header",
    enabled: true,
    risk: 2,
    cweId: 1021,
    wascId: 15,
    description:
      "Checks HTML responses for X-Frame-Options or CSP frame-ancestors protection.",
  },
  {
    id: 10021,
    name: "X-Content-Type-Options Header Missing",
    enabled: true,
    risk: 1,
    cweId: 693,
    wascId: 15,
    description:
      "Detects responses missing X-Content-Type-Options: nosniff header.",
  },
  {
    id: 10035,
    name: "Strict-Transport-Security Header Not Set",
    enabled: true,
    risk: 1,
    cweId: 319,
    wascId: 15,
    description:
      "Checks for missing Strict-Transport-Security policy header on application responses.",
  },
  {
    id: 10010,
    name: "Cookie No HttpOnly Flag",
    enabled: true,
    risk: 1,
    cweId: 1004,
    wascId: 13,
    description:
      "Inspects Set-Cookie headers for session or auth cookies missing the HttpOnly attribute.",
  },
  {
    id: 10054,
    name: "Cookie without SameSite Attribute",
    enabled: true,
    risk: 1,
    cweId: 1275,
    wascId: 13,
    description:
      "Flags Set-Cookie headers missing an explicit SameSite=Lax or SameSite=Strict attribute.",
  },
  {
    id: 10036,
    name: "Server Leaks Information via X-Powered-By / Server Headers",
    enabled: true,
    risk: 1,
    cweId: 497,
    wascId: 13,
    description:
      "Detects Server or X-Powered-By headers revealing runtime framework or version numbers.",
  },
  {
    id: 10202,
    name: "Absence of Anti-CSRF Tokens",
    enabled: true,
    risk: 2,
    cweId: 352,
    wascId: 9,
    description:
      "Inspects HTML POST forms for hidden anti-CSRF token inputs.",
  },
  {
    id: 10027,
    name: "Information Disclosure - Suspicious Comments",
    enabled: true,
    risk: 0,
    cweId: 615,
    wascId: 13,
    description:
      "Scans HTML and JavaScript responses for developer comments containing TODO, FIXME, password, or internal paths.",
  },
];

export const DEFAULT_AUTO_TAG_RULES: AutoTagRule[] = [
  {
    id: "tag-html-form",
    name: "Form",
    regex: "<form\\b",
    location: "RESPONSE_BODY",
    enabled: true,
  },
  {
    id: "tag-json-api",
    name: "JSON",
    regex: "application/json",
    location: "RESPONSE_HEADER",
    enabled: true,
  },
  {
    id: "tag-auth-endpoint",
    name: "Auth",
    regex: "/(login|signin|auth|oauth|token)",
    location: "REQUEST_URI",
    enabled: true,
  },
  {
    id: "tag-set-cookie",
    name: "Set-Cookie",
    regex: "set-cookie:",
    location: "RESPONSE_HEADER",
    enabled: true,
  },
];

export const DEFAULT_CONTEXT: ContextConfig = {
  id: "default-context",
  name: "Default Context",
  includeRegexes: ["http://127\\.0\\.0\\.1:3000/api/demo-target.*"],
  excludeRegexes: [".*\\.(png|jpg|jpeg|gif|woff2|svg)$"],
  authMethod: "FORM_BASED",
  sessionTokens: ["JSESSIONID", "PHPSESSID", "session_id", "zap_session"],
  antiCsrfTokens: ["csrf_token", "_csrf", "anticsrf", "__RequestVerificationToken"],
};
