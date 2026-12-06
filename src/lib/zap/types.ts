export type RiskLevel = 0 | 1 | 2 | 3; // 0: Informational, 1: Low, 2: Medium, 3: High
export type ConfidenceLevel = 0 | 1 | 2 | 3 | 4; // 0: False Positive, 1: Low, 2: Medium, 3: High, 4: User Confirmed

export type AlertSource = "ACTIVE" | "PASSIVE" | "MANUAL" | "TOOL" | "UNKNOWN";

export type VerificationStatus = "SUSPECTED" | "CONFIRMED" | "FALSE_POSITIVE";

export type HistoryType =
  | "PROXY"
  | "SPIDER"
  | "SCANNER"
  | "MANUAL"
  | "SPIDER_AJAX";

export interface HttpHeaderEntry {
  name: string;
  value: string;
}

export interface HttpParamEntry {
  name: string;
  value: string;
  type: "URL" | "FORM" | "COOKIE" | "HEADER" | "JSON";
}

export interface HttpMessageRecord {
  id: number;
  timestamp: string;
  method: string;
  uri: string;
  host: string;
  path: string;
  query: string;
  requestHeaders: HttpHeaderEntry[];
  requestBody: string;
  statusCode: number;
  reasonPhrase: string;
  responseHeaders: HttpHeaderEntry[];
  responseBody: string;
  contentType: string;
  rttMs: number;
  sizeBytes: number;
  historyType: HistoryType;
  tags: string[];
  note: string;
  params: HttpParamEntry[];
}

export interface AlertInstanceRef {
  uri: string;
  method: string;
  param: string;
  attack: string;
  evidence: string;
}

export interface FalsePositiveMeta {
  reason: string;
  owner: string;
  expiresAt: string;
}

export interface ZapAlert {
  id: string;
  pluginId: number;
  pluginVersion?: string;
  alertRef: string;
  name: string;
  risk: RiskLevel;
  confidence: ConfidenceLevel;
  verificationStatus?: VerificationStatus;
  source: AlertSource;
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
  cweId: number;
  wascId: number;
  owaspTop10?: string;
  asvs?: string;
  cvssVector?: string;
  cvssScore?: number;
  curlReplay?: string;
  artifactHash?: string;
  rootCauseKey?: string;
  instances?: AlertInstanceRef[];
  fpMeta?: FalsePositiveMeta;
  aiTriageNote?: {
    advisoryVerdict: string;
    confidenceScore: number;
    rationale: string;
    modelVersion: string;
    generatedAt: string;
  };
  historyId: number;
  tags: Record<string, string>;
  timestamp: string;
}

export interface SiteTreeNode {
  id: string;
  name: string;
  fullUri: string;
  host: string;
  isHost: boolean;
  isLeaf: boolean;
  method?: string;
  inScope: boolean;
  historyIds: number[];
  alertCounts: Record<RiskLevel, number>;
  children: SiteTreeNode[];
}

export type PolicyThreshold = "OFF" | "LOW" | "MEDIUM" | "HIGH";
export type PolicyStrength = "LOW" | "MEDIUM" | "HIGH" | "INSANE";

export interface ScanRuleConfig {
  id: number;
  version?: string;
  name: string;
  category:
    | "Injection"
    | "Cross-Site Scripting"
    | "Path Traversal"
    | "Server Configuration"
    | "Authentication & Session"
    | "Information Disclosure";
  threshold: PolicyThreshold;
  strength: PolicyStrength;
  cweId: number;
  wascId: number;
  description: string;
}

export interface ScanPolicy {
  id: string;
  name: string;
  description: string;
  defaultThreshold: PolicyThreshold;
  defaultStrength: PolicyStrength;
  rules: ScanRuleConfig[];
}

export interface PassiveRuleConfig {
  id: number;
  name: string;
  enabled: boolean;
  risk: RiskLevel;
  cweId: number;
  wascId: number;
  description: string;
}

export interface AutoTagRule {
  id: string;
  name: string;
  regex: string;
  location: "RESPONSE_BODY" | "RESPONSE_HEADER" | "REQUEST_URI";
  enabled: boolean;
}

export interface BreakpointRule {
  id: string;
  name: string;
  enabled: boolean;
  location: "URL" | "HEADER" | "BODY";
  matchType: "CONTAINS" | "REGEX" | "EQUALS";
  pattern: string;
  direction: "REQUEST" | "RESPONSE" | "BOTH";
}

export interface DiscoveredParam {
  key: string;
  site: string;
  name: string;
  type: "URL" | "FORM" | "COOKIE" | "HEADER" | "JSON";
  occurrences: number;
  sampleValues: string[];
  flags: ("SESSION" | "ANTI_CSRF")[];
}

export interface HttpSessionEntry {
  id: string;
  site: string;
  name: string;
  tokenName: string;
  tokenValue: string;
  messagesMatched: number;
  active: boolean;
  createdAt: string;
}

export type JobStatus =
  | "QUEUED"
  | "RUNNING"
  | "PAUSED"
  | "COMPLETED"
  | "FAILED"
  | "STOPPED";

export interface ScanTelemetry {
  correlationId: string;
  seed: number;
  engineVersion: string;
  networkMs: number;
  parsingMs: number;
  analysisMs: number;
  requestsPerSec: number;
  throttledCount: number;
  wafDetected: boolean;
  errorCount: number;
}

export interface ActiveScanJob {
  id: string;
  correlationId?: string;
  targetUrl: string;
  policyId: string;
  policyName: string;
  status: JobStatus;
  progress: number;
  startedAt: string;
  finishedAt?: string;
  requestsSent: number;
  alertsRaised: number;
  currentPlugin: string;
  telemetry?: ScanTelemetry;
  pluginProgress: {
    pluginId: number;
    name: string;
    category: string;
    status: "PENDING" | "RUNNING" | "COMPLETED" | "STOPPED";
    requests: number;
    alerts: number;
    durationMs: number;
  }[];
}

export interface ContextConfig {
  id: string;
  name: string;
  includeRegexes: string[];
  excludeRegexes: string[];
  authMethod: "MANUAL" | "FORM_BASED" | "HTTP_BASIC" | "JSON_BASED" | "SCRIPT";
  sessionTokens: string[];
  antiCsrfTokens: string[];
  authHeader?: string;
  authCheckUrl?: string;
  authLoggedInPattern?: string;
}

export interface BenchmarkCaseOutcome {
  id: string;
  title: string;
  cweId: number;
  category: string;
  expectedVulnerable: boolean;
  detected: boolean;
  classification: "TP" | "FP" | "TN" | "FN";
  matchedRule?: string;
  verificationStatus?: VerificationStatus;
  requestsUsed: number;
  durationMs: number;
}

export interface BenchmarkCategoryMetrics {
  category: string;
  cweId: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision: number;
  recall: number;
  fpr: number;
  f1: number;
  owaspScore: number; // TPR - FPR
}

export interface BenchmarkScorecard {
  runAt: string;
  correlationId: string;
  engineVersion: string;
  totalCases: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision: number;
  recall: number;
  fpr: number;
  f1: number;
  owaspScore: number;
  totalDurationMs: number;
  totalRequests: number;
  requestsPerFinding: number;
  gatePassed: boolean;
  gateDetails: string;
  categories: BenchmarkCategoryMetrics[];
  cases: BenchmarkCaseOutcome[];
}

export interface ScanRunRecord {
  runId: string;
  correlationId: string;
  targetUrl: string;
  policyId: string;
  policyName: string;
  createdAt: string;
  engineVersion: string;
  seed: number;
  requestsSent: number;
  durationMs: number;
  telemetry?: ScanTelemetry;
  alerts: Omit<ZapAlert, "historyId">[];
}

export interface ScanDiffResult {
  baselineRunId: string;
  currentRunId: string;
  newAlerts: Omit<ZapAlert, "historyId">[];
  fixedAlerts: Omit<ZapAlert, "historyId">[];
  unchangedAlerts: Omit<ZapAlert, "historyId">[];
  regressions: Omit<ZapAlert, "historyId">[];
  qualityGatePassed: boolean;
  qualityGateReason: string;
}

export const RISK_LABELS: Record<RiskLevel, string> = {
  3: "High",
  2: "Medium",
  1: "Low",
  0: "Informational",
};

export const CONFIDENCE_LABELS: Record<ConfidenceLevel, string> = {
  0: "False Positive",
  1: "Low",
  2: "Medium",
  3: "High",
  4: "Confirmed",
};
