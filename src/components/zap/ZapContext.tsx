"use client";

import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  DEFAULT_AUTO_TAG_RULES,
  DEFAULT_CONTEXT,
  DEFAULT_PASSIVE_RULES,
  DEFAULT_SCAN_POLICIES,
} from "@/lib/zap/policies";
import {
  applyAutoTags,
  buildAlertId,
  extractParamsFromMessage,
  extractSessionsFromMessage,
  mergeDiscoveredParams,
  runPassiveScanOnMessage,
} from "@/lib/zap/passive-scanner";
import { buildSiteTree } from "@/lib/zap/site-tree";
import { readSseStream } from "@/lib/zap/sse-client";
import {
  clearPersistedSession,
  loadConsentAccepted,
  loadPersistedSession,
  saveConsentAccepted,
  savePersistedSession,
} from "@/lib/zap/storage";
import {
  ActiveScanJob,
  AutoTagRule,
  BreakpointRule,
  ConfidenceLevel,
  ContextConfig,
  DiscoveredParam,
  HttpHeaderEntry,
  HttpMessageRecord,
  HttpSessionEntry,
  PassiveRuleConfig,
  PolicyStrength,
  PolicyThreshold,
  RiskLevel,
  ScanPolicy,
  SiteTreeNode,
  ZapAlert,
} from "@/lib/zap/types";

export type WorkbenchTab =
  | "quickstart"
  | "history"
  | "alerts"
  | "ascan"
  | "policies"
  | "breakpoints"
  | "params";

export interface InterceptedBreakpointItem {
  id: string;
  ruleName: string;
  direction: "REQUEST" | "RESPONSE";
  uri: string;
  method: string;
  requestHeaders: HttpHeaderEntry[];
  requestBody: string;
  followRedirects: boolean;
}

export interface CrawlErrorEntry {
  uri: string;
  method: string;
  reason: string;
}

interface ZapContextValue {
  activeTab: WorkbenchTab;
  setActiveTab: (tab: WorkbenchTab) => void;
  darkMode: boolean;
  toggleDarkMode: () => void;

  // Authorization & Consent Gate
  consentAccepted: boolean;
  requiresAccessKey: boolean;
  accessKeyUnlocked: boolean;
  acceptAuthorizationGate: (accessKey?: string) => Promise<void>;
  buildWorkbenchHeaders: () => Record<string, string>;

  // Session data
  messages: HttpMessageRecord[];
  alerts: ZapAlert[];
  siteTree: SiteTreeNode[];
  scopeHosts: Record<string, boolean>;
  toggleHostScope: (hostKey: string) => void;
  selectedMessageId: number | null;
  setSelectedMessageId: (id: number | null) => void;
  selectedAlertId: string | null;
  setSelectedAlertId: (id: string | null) => void;
  selectedSiteFilter: string | null;
  setSelectedSiteFilter: (uriPrefix: string | null) => void;

  // Context, policies, passive rules, auto tags
  contextConfig: ContextConfig;
  setContextConfig: React.Dispatch<React.SetStateAction<ContextConfig>>;
  policies: ScanPolicy[];
  updatePolicyRule: (
    policyId: string,
    ruleId: number,
    patch: { threshold?: PolicyThreshold; strength?: PolicyStrength }
  ) => void;
  passiveRules: PassiveRuleConfig[];
  togglePassiveRule: (ruleId: number) => void;
  autoTagRules: AutoTagRule[];
  toggleAutoTagRule: (id: string) => void;
  addAutoTagRule: (rule: Omit<AutoTagRule, "id">) => void;

  // Discovered params & HTTP sessions
  discoveredParams: DiscoveredParam[];
  httpSessions: HttpSessionEntry[];
  setActiveSession: (sessionId: string) => void;

  // Breakpoints
  breakEnabled: boolean;
  setBreakEnabled: (v: boolean) => void;
  breakpointRules: BreakpointRule[];
  addBreakpointRule: (rule: Omit<BreakpointRule, "id">) => void;
  toggleBreakpointRule: (id: string) => void;
  deleteBreakpointRule: (id: string) => void;
  pendingBreakpoint: InterceptedBreakpointItem | null;
  submitBreakpointContinue: (edited: {
    uri: string;
    method: string;
    requestHeaders: HttpHeaderEntry[];
    requestBody: string;
  }) => Promise<void>;
  dropPendingBreakpoint: () => void;

  // History actions
  updateMessageNote: (id: number, note: string) => void;
  updateMessageTags: (id: number, tags: string[]) => void;
  purgeSession: () => void;

  // Alert CRUD
  updateAlert: (
    id: string,
    patch: Partial<
      Pick<
        ZapAlert,
        "name" | "risk" | "confidence" | "description" | "solution" | "otherInfo" | "tags"
      >
    >
  ) => void;
  addManualAlert: (input: {
    name: string;
    risk: RiskLevel;
    confidence: ConfidenceLevel;
    uri: string;
    method: string;
    param: string;
    description: string;
    solution: string;
    cweId: number;
  }) => void;
  deleteAlert: (id: string) => void;

  // Manual request & scan actions
  manualEditorOpen: boolean;
  setManualEditorOpen: (open: boolean) => void;
  manualDraft: {
    method: string;
    uri: string;
    headersText: string;
    body: string;
  };
  setManualDraft: React.Dispatch<
    React.SetStateAction<{
      method: string;
      uri: string;
      headersText: string;
      body: string;
    }>
  >;
  openResendInEditor: (msg: HttpMessageRecord) => void;
  sendManualRequest: (params: {
    method: string;
    uri: string;
    requestHeaders: HttpHeaderEntry[];
    requestBody: string;
    followRedirects: boolean;
  }) => Promise<HttpMessageRecord | null>;

  // Spider & Active Scan (with SSE streaming + cancellation)
  isScanning: boolean;
  scanStatusText: string;
  scanError: string | null;
  crawlErrors: CrawlErrorEntry[];
  activeScanJobs: ActiveScanJob[];
  runAutomatedScan: (
    targetUrl: string,
    policyId: string,
    runActive: boolean
  ) => Promise<void>;
  runActiveScanOnly: (targetUrl: string, policyId: string) => Promise<void>;
  cancelCurrentScan: () => void;
  stopActiveScan: (jobId: string) => void;

  // Report modal
  reportModalOpen: boolean;
  setReportModalOpen: (open: boolean) => void;
}

const ZapContext = createContext<ZapContextValue | null>(null);

const INITIAL_BREAKPOINT_RULES: BreakpointRule[] = [
  {
    id: "brk-login-post",
    name: "Intercept Login Submissions",
    enabled: true,
    location: "URL",
    matchType: "CONTAINS",
    pattern: "/login",
    direction: "REQUEST",
  },
  {
    id: "brk-admin",
    name: "Intercept Admin Paths",
    enabled: false,
    location: "URL",
    matchType: "REGEX",
    pattern: "/(admin|config|debug)",
    direction: "BOTH",
  },
];

export function ZapProvider({ children }: { children: React.ReactNode }) {
  const [activeTab, setActiveTab] = useState<WorkbenchTab>("quickstart");
  const [darkMode, setDarkMode] = useState(false);

  const [consentAccepted, setConsentAccepted] = useState(true);
  const [requiresAccessKey, setRequiresAccessKey] = useState(false);
  const [accessKeyUnlocked, setAccessKeyUnlocked] = useState(true);
  // Operator access key kept strictly in JS memory (never localStorage)
  const accessKeyRef = useRef<string>("");

  const [messages, setMessages] = useState<HttpMessageRecord[]>([]);
  const [alerts, setAlerts] = useState<ZapAlert[]>([]);
  const [scopeHosts, setScopeHosts] = useState<Record<string, boolean>>({});
  const [selectedMessageId, setSelectedMessageId] = useState<number | null>(null);
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);
  const [selectedSiteFilter, setSelectedSiteFilter] = useState<string | null>(null);

  const [contextConfig, setContextConfig] = useState<ContextConfig>({
    ...DEFAULT_CONTEXT,
    includeRegexes: [],
  });
  const [policies, setPolicies] = useState<ScanPolicy[]>(DEFAULT_SCAN_POLICIES);
  const [passiveRules, setPassiveRules] =
    useState<PassiveRuleConfig[]>(DEFAULT_PASSIVE_RULES);
  const [autoTagRules, setAutoTagRules] =
    useState<AutoTagRule[]>(DEFAULT_AUTO_TAG_RULES);

  const [discoveredParams, setDiscoveredParams] = useState<DiscoveredParam[]>([]);
  const [httpSessions, setHttpSessions] = useState<HttpSessionEntry[]>([]);

  const [breakEnabled, setBreakEnabled] = useState(false);
  const [breakpointRules, setBreakpointRules] = useState<BreakpointRule[]>(
    INITIAL_BREAKPOINT_RULES
  );
  const [pendingBreakpoint, setPendingBreakpoint] =
    useState<InterceptedBreakpointItem | null>(null);

  const [manualEditorOpen, setManualEditorOpen] = useState(false);
  const [manualDraft, setManualDraft] = useState({
    method: "GET",
    uri: "",
    headersText: "User-Agent: AppSec-Workbench/1.0\nAccept: text/html,application/json",
    body: "",
  });

  const [isScanning, setIsScanning] = useState(false);
  const [scanStatusText, setScanStatusText] = useState("");
  const [scanError, setScanError] = useState<string | null>(null);
  const [crawlErrors, setCrawlErrors] = useState<CrawlErrorEntry[]>([]);
  const [activeScanJobs, setActiveScanJobs] = useState<ActiveScanJob[]>([]);
  const [reportModalOpen, setReportModalOpen] = useState(false);

  const nextIdRef = useRef(1);
  const hydratedRef = useRef(false);
  const scanAbortRef = useRef<AbortController | null>(null);

  // Hydrate persisted session & check server auth requirements on mount
  useEffect(() => {
    setConsentAccepted(loadConsentAccepted());

    const persisted = loadPersistedSession();
    if (persisted) {
      if (Array.isArray(persisted.messages)) setMessages(persisted.messages);
      if (Array.isArray(persisted.alerts)) setAlerts(persisted.alerts);
      if (persisted.scopeHosts) setScopeHosts(persisted.scopeHosts);
      if (persisted.contextConfig) setContextConfig(persisted.contextConfig);
      if (Array.isArray(persisted.policies)) setPolicies(persisted.policies);
      if (Array.isArray(persisted.passiveRules)) setPassiveRules(persisted.passiveRules);
      if (Array.isArray(persisted.autoTagRules)) setAutoTagRules(persisted.autoTagRules);
      if (Array.isArray(persisted.breakpointRules))
        setBreakpointRules(persisted.breakpointRules);
      if (Array.isArray(persisted.discoveredParams))
        setDiscoveredParams(persisted.discoveredParams);
      if (Array.isArray(persisted.httpSessions)) setHttpSessions(persisted.httpSessions);
      if (Array.isArray(persisted.activeScanJobs))
        setActiveScanJobs(persisted.activeScanJobs);
      if (typeof persisted.nextId === "number" && persisted.nextId > 0) {
        nextIdRef.current = persisted.nextId;
      }
    }
    hydratedRef.current = true;

    fetch("/api/zap/auth")
      .then((r) => r.json())
      .then((data) => {
        if (data?.requiresAccessKey) {
          setRequiresAccessKey(true);
          setAccessKeyUnlocked(false);
        }
      })
      .catch(() => {
        // Ignore transient status fetch failure
      });
  }, []);

  // Persist session changes to localStorage safely
  useEffect(() => {
    if (!hydratedRef.current) return;
    savePersistedSession({
      messages,
      alerts,
      scopeHosts,
      contextConfig,
      policies,
      passiveRules,
      autoTagRules,
      breakpointRules,
      discoveredParams,
      httpSessions,
      activeScanJobs,
      nextId: nextIdRef.current,
    });
  }, [
    activeScanJobs,
    alerts,
    autoTagRules,
    breakpointRules,
    contextConfig,
    discoveredParams,
    httpSessions,
    messages,
    passiveRules,
    policies,
    scopeHosts,
  ]);

  const buildWorkbenchHeaders = useCallback((): Record<string, string> => {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
    };
    if (consentAccepted) {
      headers["X-Workbench-Consent"] = "authorized";
    }
    if (accessKeyRef.current) {
      headers["Authorization"] = `Bearer ${accessKeyRef.current}`;
    }
    return headers;
  }, [consentAccepted]);

  const acceptAuthorizationGate = useCallback(
    async (accessKey?: string) => {
      if (requiresAccessKey) {
        const res = await fetch("/api/zap/auth", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ accessKey: accessKey || "" }),
        });
        const data = await res.json();
        if (!res.ok || !data.valid) {
          throw new Error(data.error || "Invalid operator access key.");
        }
        accessKeyRef.current = (accessKey || "").trim();
        setAccessKeyUnlocked(true);
      }
      saveConsentAccepted(true);
      setConsentAccepted(true);
    },
    [requiresAccessKey]
  );

  const toggleDarkMode = useCallback(() => {
    setDarkMode((prev) => {
      const next = !prev;
      if (typeof document !== "undefined") {
        document.documentElement.classList.toggle("dark", next);
      }
      return next;
    });
  }, []);

  const ingestMessages = useCallback(
    (rawMessages: Omit<HttpMessageRecord, "id">[]) => {
      if (rawMessages.length === 0) return [];

      const stamped: HttpMessageRecord[] = rawMessages.map((m) => {
        const id = nextIdRef.current++;
        const fullMsg: HttpMessageRecord = {
          ...m,
          id,
          params:
            m.params && m.params.length > 0
              ? m.params
              : extractParamsFromMessage(m.uri, m.requestHeaders, m.requestBody),
        };
        fullMsg.tags = applyAutoTags(fullMsg, autoTagRules);
        return fullMsg;
      });

      setMessages((prev) => [...prev, ...stamped]);

      const passiveAlerts: ZapAlert[] = [];
      for (const msg of stamped) {
        passiveAlerts.push(
          ...runPassiveScanOnMessage(
            msg,
            passiveRules,
            contextConfig.antiCsrfTokens
          )
        );
      }

      if (passiveAlerts.length > 0) {
        setAlerts((prev) => {
          const map = new Map(prev.map((a) => [a.id, a]));
          for (const a of passiveAlerts) {
            if (!map.has(a.id)) map.set(a.id, a);
          }
          return Array.from(map.values());
        });
      }

      setDiscoveredParams((prev) => {
        let current = prev;
        for (const msg of stamped) {
          current = mergeDiscoveredParams(
            current,
            msg,
            contextConfig.sessionTokens,
            contextConfig.antiCsrfTokens
          );
        }
        return current;
      });

      setHttpSessions((prev) => {
        let current = prev;
        for (const msg of stamped) {
          current = extractSessionsFromMessage(
            current,
            msg,
            contextConfig.sessionTokens
          );
        }
        return current;
      });

      setSelectedMessageId((prev) => prev ?? stamped[0]?.id ?? null);
      return stamped;
    },
    [autoTagRules, contextConfig.antiCsrfTokens, contextConfig.sessionTokens, passiveRules]
  );

  const matchesBreakpoint = useCallback(
    (uri: string, headers: HttpHeaderEntry[], body: string): BreakpointRule | undefined => {
      if (!breakEnabled) return undefined;
      for (const rule of breakpointRules) {
        if (!rule.enabled || rule.direction === "RESPONSE") continue;
        const targetText =
          rule.location === "URL"
            ? uri
            : rule.location === "HEADER"
            ? headers.map((h) => `${h.name}: ${h.value}`).join("\n")
            : body;

        if (rule.matchType === "CONTAINS" && targetText.includes(rule.pattern)) {
          return rule;
        }
        if (rule.matchType === "EQUALS" && targetText === rule.pattern) {
          return rule;
        }
        if (rule.matchType === "REGEX") {
          try {
            if (new RegExp(rule.pattern, "i").test(targetText)) return rule;
          } catch {
            // ignore
          }
        }
      }
      return undefined;
    },
    [breakEnabled, breakpointRules]
  );

  const executeAndIngest = useCallback(
    async (params: {
      method: string;
      uri: string;
      requestHeaders: HttpHeaderEntry[];
      requestBody: string;
      followRedirects: boolean;
    }): Promise<HttpMessageRecord | null> => {
      const res = await fetch("/api/zap/send", {
        method: "POST",
        headers: buildWorkbenchHeaders(),
        body: JSON.stringify({
          ...params,
          historyType: "MANUAL",
          includeRegexes: contextConfig.includeRegexes,
          excludeRegexes: contextConfig.excludeRegexes,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || "Request failed");
      }
      const inserted = ingestMessages([data.message]);
      if (inserted[0]) {
        setSelectedMessageId(inserted[0].id);
        return inserted[0];
      }
      return null;
    },
    [
      buildWorkbenchHeaders,
      contextConfig.excludeRegexes,
      contextConfig.includeRegexes,
      ingestMessages,
    ]
  );

  const sendManualRequest = useCallback(
    async (params: {
      method: string;
      uri: string;
      requestHeaders: HttpHeaderEntry[];
      requestBody: string;
      followRedirects: boolean;
    }): Promise<HttpMessageRecord | null> => {
      const matched = matchesBreakpoint(
        params.uri,
        params.requestHeaders,
        params.requestBody
      );
      if (matched) {
        setPendingBreakpoint({
          id: `brk-${Date.now()}`,
          ruleName: matched.name,
          direction: "REQUEST",
          uri: params.uri,
          method: params.method,
          requestHeaders: params.requestHeaders,
          requestBody: params.requestBody,
          followRedirects: params.followRedirects,
        });
        setManualEditorOpen(false);
        setActiveTab("breakpoints");
        return null;
      }
      return executeAndIngest(params);
    },
    [executeAndIngest, matchesBreakpoint]
  );

  const submitBreakpointContinue = useCallback(
    async (edited: {
      uri: string;
      method: string;
      requestHeaders: HttpHeaderEntry[];
      requestBody: string;
    }) => {
      if (!pendingBreakpoint) return;
      const followRedirects = pendingBreakpoint.followRedirects;
      setPendingBreakpoint(null);
      await executeAndIngest({ ...edited, followRedirects });
      setActiveTab("history");
    },
    [executeAndIngest, pendingBreakpoint]
  );

  const dropPendingBreakpoint = useCallback(() => {
    setPendingBreakpoint(null);
  }, []);

  const runActiveScanInternal = useCallback(
    async (
      targetUrl: string,
      policyId: string,
      candidateMessages: HttpMessageRecord[],
      signal: AbortSignal
    ) => {
      const policy = policies.find((p) => p.id === policyId) || policies[0];
      const jobId = `ascan-${Date.now()}`;
      const startedAt = new Date().toISOString();

      const targetHost = (() => {
        try {
          return new URL(targetUrl).origin;
        } catch {
          return targetUrl;
        }
      })();

      const matchingMessages = candidateMessages.filter((m) =>
        m.uri.startsWith(targetHost)
      );
      const targets =
        matchingMessages.length > 0
          ? matchingMessages.map((m) => ({
              uri: m.uri,
              method: m.method,
              requestBody: m.requestBody,
            }))
          : [{ uri: targetUrl, method: "GET" }];

      const enabledRules = policy.rules.filter((r) => r.threshold !== "OFF");
      const initialJob: ActiveScanJob = {
        id: jobId,
        targetUrl,
        policyId: policy.id,
        policyName: policy.name,
        status: "RUNNING",
        progress: 0,
        startedAt,
        requestsSent: 0,
        alertsRaised: 0,
        currentPlugin: enabledRules[0]?.name || "Initializing",
        pluginProgress: enabledRules.map((r) => ({
          pluginId: r.id,
          name: r.name,
          category: r.category,
          status: "PENDING",
          requests: 0,
          alerts: 0,
          durationMs: 0,
        })),
      };

      setActiveScanJobs((prev) => [initialJob, ...prev]);

      const res = await fetch("/api/zap/ascan", {
        method: "POST",
        headers: {
          ...buildWorkbenchHeaders(),
          Accept: "text/event-stream",
        },
        body: JSON.stringify({
          policy,
          targets,
          stream: true,
          includeRegexes: contextConfig.includeRegexes,
          excludeRegexes: contextConfig.excludeRegexes,
        }),
        signal,
      });

      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        setActiveScanJobs((prev) =>
          prev.map((j) =>
            j.id === jobId
              ? { ...j, status: "STOPPED", finishedAt: new Date().toISOString() }
              : j
          )
        );
        throw new Error(errData.error || "Active scan failed");
      }

      let totalRequests = 0;
      let totalAlerts = 0;
      let lastMessageId = matchingMessages[0]?.id ?? 1;

      await readSseStream(
        res,
        (event, raw) => {
          const data = (raw || {}) as Record<string, unknown>;
          if (event === "plugin_start") {
            const pluginId = Number(data.pluginId);
            const name = String(data.name || "");
            const idx = Number(data.index || 0);
            const total = Math.max(1, Number(data.total || 1));
            setScanStatusText(`Active Scan: running ${name} (${idx + 1}/${total})...`);
            setActiveScanJobs((prev) =>
              prev.map((j) =>
                j.id === jobId
                  ? {
                      ...j,
                      currentPlugin: name,
                      progress: Math.round((idx / total) * 100),
                      pluginProgress: j.pluginProgress.map((p) =>
                        p.pluginId === pluginId ? { ...p, status: "RUNNING" } : p
                      ),
                    }
                  : j
              )
            );
          } else if (event === "message" && data.message) {
            totalRequests += 1;
            const inserted = ingestMessages([
              data.message as Omit<HttpMessageRecord, "id">,
            ]);
            if (inserted[0]) lastMessageId = inserted[0].id;
            setActiveScanJobs((prev) =>
              prev.map((j) =>
                j.id === jobId ? { ...j, requestsSent: totalRequests } : j
              )
            );
          } else if (event === "alert" && data.alert) {
            totalAlerts += 1;
            const alertPayload = data.alert as Omit<ZapAlert, "historyId">;
            const fullAlert: ZapAlert = {
              ...alertPayload,
              historyId: lastMessageId,
            };
            setAlerts((prev) => {
              const map = new Map(prev.map((a) => [a.id, a]));
              map.set(fullAlert.id, fullAlert);
              return Array.from(map.values());
            });
            setActiveScanJobs((prev) =>
              prev.map((j) =>
                j.id === jobId ? { ...j, alertsRaised: totalAlerts } : j
              )
            );
          } else if (event === "plugin_done") {
            const stat = data as ActiveScanJob["pluginProgress"][number];
            setActiveScanJobs((prev) =>
              prev.map((j) =>
                j.id === jobId
                  ? {
                      ...j,
                      pluginProgress: j.pluginProgress.map((p) =>
                        p.pluginId === stat.pluginId ? stat : p
                      ),
                    }
                  : j
              )
            );
          } else if (event === "fatal") {
            throw new Error(String(data.error || "Active scan error"));
          } else if (event === "done") {
            setActiveScanJobs((prev) =>
              prev.map((j) =>
                j.id === jobId
                  ? {
                      ...j,
                      status: "COMPLETED",
                      progress: 100,
                      finishedAt: new Date().toISOString(),
                      currentPlugin: "Completed",
                    }
                  : j
              )
            );
          }
        },
        signal
      );
    },
    [
      buildWorkbenchHeaders,
      contextConfig.excludeRegexes,
      contextConfig.includeRegexes,
      ingestMessages,
      policies,
    ]
  );

  const cancelCurrentScan = useCallback(() => {
    if (scanAbortRef.current) {
      scanAbortRef.current.abort();
      scanAbortRef.current = null;
    }
    setIsScanning(false);
    setScanStatusText("Scan cancelled by operator.");
    setActiveScanJobs((prev) =>
      prev.map((j) =>
        j.status === "RUNNING"
          ? {
              ...j,
              status: "STOPPED",
              finishedAt: new Date().toISOString(),
              currentPlugin: "Stopped",
            }
          : j
      )
    );
  }, []);

  const runAutomatedScan = useCallback(
    async (targetUrl: string, policyId: string, runActive: boolean) => {
      if (scanAbortRef.current) {
        scanAbortRef.current.abort();
      }
      const controller = new AbortController();
      scanAbortRef.current = controller;

      setIsScanning(true);
      setScanError(null);
      setCrawlErrors([]);
      setScanStatusText("Spidering target URLs and parsing DOM links/forms...");

      try {
        const spiderRes = await fetch("/api/zap/spider", {
          method: "POST",
          headers: {
            ...buildWorkbenchHeaders(),
            Accept: "text/event-stream",
          },
          body: JSON.stringify({
            targetUrl,
            maxPages: 35,
            maxDepth: 3,
            stream: true,
            includeRegexes: contextConfig.includeRegexes,
            excludeRegexes: contextConfig.excludeRegexes,
          }),
          signal: controller.signal,
        });

        if (!spiderRes.ok) {
          const errData = await spiderRes.json().catch(() => ({}));
          throw new Error(errData.error || "Spider failed");
        }

        const crawledMessages: HttpMessageRecord[] = [];
        await readSseStream(
          spiderRes,
          (event, raw) => {
            const data = (raw || {}) as Record<string, unknown>;
            if (event === "message" && data.message) {
              const inserted = ingestMessages([
                data.message as Omit<HttpMessageRecord, "id">,
              ]);
              crawledMessages.push(...inserted);
              setScanStatusText(
                `Spidering: discovered ${crawledMessages.length} endpoint(s)...`
              );
            } else if (event === "crawl_error") {
              setCrawlErrors((prev) => [
                ...prev,
                {
                  uri: String(data.uri || ""),
                  method: String(data.method || "GET"),
                  reason: String(data.reason || "Failed"),
                },
              ]);
            } else if (event === "fatal") {
              throw new Error(String(data.error || "Spider failed"));
            }
          },
          controller.signal
        );

        if (controller.signal.aborted) return;

        setScanStatusText(
          `Spider complete (${crawledMessages.length} endpoints). ${
            runActive ? "Starting active scan probes..." : "Passive analysis complete."
          }`
        );

        if (runActive) {
          await runActiveScanInternal(
            targetUrl,
            policyId,
            crawledMessages,
            controller.signal
          );
          if (!controller.signal.aborted) {
            setScanStatusText("Automated scan complete.");
          }
        }
      } catch (err) {
        if ((err as Error)?.name === "AbortError") {
          setScanStatusText("Scan cancelled by operator.");
        } else {
          setScanError(err instanceof Error ? err.message : "Scan failed");
          setScanStatusText("");
        }
      } finally {
        if (scanAbortRef.current === controller) {
          scanAbortRef.current = null;
        }
        setIsScanning(false);
      }
    },
    [
      buildWorkbenchHeaders,
      contextConfig.excludeRegexes,
      contextConfig.includeRegexes,
      ingestMessages,
      runActiveScanInternal,
    ]
  );

  const runActiveScanOnly = useCallback(
    async (targetUrl: string, policyId: string) => {
      if (scanAbortRef.current) {
        scanAbortRef.current.abort();
      }
      const controller = new AbortController();
      scanAbortRef.current = controller;

      setIsScanning(true);
      setScanError(null);
      setScanStatusText(`Running active scan against ${targetUrl}...`);
      try {
        await runActiveScanInternal(
          targetUrl,
          policyId,
          messages,
          controller.signal
        );
        if (!controller.signal.aborted) {
          setScanStatusText("Active scan complete.");
        }
        setActiveTab("ascan");
      } catch (err) {
        if ((err as Error)?.name === "AbortError") {
          setScanStatusText("Scan cancelled by operator.");
        } else {
          setScanError(err instanceof Error ? err.message : "Active scan failed");
          setScanStatusText("");
        }
      } finally {
        if (scanAbortRef.current === controller) {
          scanAbortRef.current = null;
        }
        setIsScanning(false);
      }
    },
    [messages, runActiveScanInternal]
  );

  const stopActiveScan = useCallback(
    (jobId: string) => {
      cancelCurrentScan();
      setActiveScanJobs((prev) =>
        prev.map((j) =>
          j.id === jobId
            ? { ...j, status: "STOPPED", finishedAt: new Date().toISOString() }
            : j
        )
      );
    },
    [cancelCurrentScan]
  );

  const toggleHostScope = useCallback((hostKey: string) => {
    setScopeHosts((prev) => ({
      ...prev,
      [hostKey]: !(prev[hostKey] ?? true),
    }));
  }, []);

  const updateMessageNote = useCallback((id: number, note: string) => {
    setMessages((prev) => prev.map((m) => (m.id === id ? { ...m, note } : m)));
  }, []);

  const updateMessageTags = useCallback((id: number, tags: string[]) => {
    setMessages((prev) => prev.map((m) => (m.id === id ? { ...m, tags } : m)));
  }, []);

  const purgeSession = useCallback(() => {
    cancelCurrentScan();
    setMessages([]);
    setAlerts([]);
    setDiscoveredParams([]);
    setHttpSessions([]);
    setActiveScanJobs([]);
    setCrawlErrors([]);
    setSelectedMessageId(null);
    setSelectedAlertId(null);
    setSelectedSiteFilter(null);
    nextIdRef.current = 1;
    clearPersistedSession();
  }, [cancelCurrentScan]);

  const updateAlert = useCallback(
    (
      id: string,
      patch: Partial<
        Pick<
          ZapAlert,
          "name" | "risk" | "confidence" | "description" | "solution" | "otherInfo" | "tags"
        >
      >
    ) => {
      setAlerts((prev) => prev.map((a) => (a.id === id ? { ...a, ...patch } : a)));
    },
    []
  );

  const addManualAlert = useCallback(
    (input: {
      name: string;
      risk: RiskLevel;
      confidence: ConfidenceLevel;
      uri: string;
      method: string;
      param: string;
      description: string;
      solution: string;
      cweId: number;
    }) => {
      const id =
        buildAlertId(99999, input.method, input.uri, input.param) + `:${Date.now()}`;
      const newAlert: ZapAlert = {
        id,
        pluginId: 99999,
        alertRef: "manual",
        name: input.name,
        risk: input.risk,
        confidence: input.confidence,
        source: "MANUAL",
        uri: input.uri,
        method: input.method.toUpperCase(),
        param: input.param,
        attack: "",
        evidence: "",
        inputVector: input.param ? `Manual: ${input.param}` : "",
        description: input.description,
        otherInfo: "Raised manually in AppSec Workbench.",
        solution: input.solution,
        reference: "",
        cweId: input.cweId,
        wascId: 0,
        historyId: selectedMessageId || 0,
        tags:
          input.cweId > 0
            ? {
                [`CWE-${input.cweId}`]: `https://cwe.mitre.org/data/definitions/${input.cweId}.html`,
              }
            : {},
        timestamp: new Date().toISOString(),
      };
      setAlerts((prev) => [newAlert, ...prev]);
      setSelectedAlertId(id);
    },
    [selectedMessageId]
  );

  const deleteAlert = useCallback((id: string) => {
    setAlerts((prev) => prev.filter((a) => a.id !== id));
    setSelectedAlertId((prev) => (prev === id ? null : prev));
  }, []);

  const updatePolicyRule = useCallback(
    (
      policyId: string,
      ruleId: number,
      patch: { threshold?: PolicyThreshold; strength?: PolicyStrength }
    ) => {
      setPolicies((prev) =>
        prev.map((pol) =>
          pol.id === policyId
            ? {
                ...pol,
                rules: pol.rules.map((r) => (r.id === ruleId ? { ...r, ...patch } : r)),
              }
            : pol
        )
      );
    },
    []
  );

  const togglePassiveRule = useCallback((ruleId: number) => {
    setPassiveRules((prev) =>
      prev.map((r) => (r.id === ruleId ? { ...r, enabled: !r.enabled } : r))
    );
  }, []);

  const toggleAutoTagRule = useCallback((id: string) => {
    setAutoTagRules((prev) =>
      prev.map((r) => (r.id === id ? { ...r, enabled: !r.enabled } : r))
    );
  }, []);

  const addAutoTagRule = useCallback((rule: Omit<AutoTagRule, "id">) => {
    setAutoTagRules((prev) => [...prev, { ...rule, id: `tag-${Date.now()}` }]);
  }, []);

  const setActiveSession = useCallback((sessionId: string) => {
    setHttpSessions((prev) => {
      const target = prev.find((s) => s.id === sessionId);
      if (!target) return prev;
      return prev.map((s) =>
        s.site === target.site ? { ...s, active: s.id === sessionId } : s
      );
    });
  }, []);

  const addBreakpointRule = useCallback((rule: Omit<BreakpointRule, "id">) => {
    setBreakpointRules((prev) => [...prev, { ...rule, id: `brk-${Date.now()}` }]);
  }, []);

  const toggleBreakpointRule = useCallback((id: string) => {
    setBreakpointRules((prev) =>
      prev.map((r) => (r.id === id ? { ...r, enabled: !r.enabled } : r))
    );
  }, []);

  const deleteBreakpointRule = useCallback((id: string) => {
    setBreakpointRules((prev) => prev.filter((r) => r.id !== id));
  }, []);

  const openResendInEditor = useCallback((msg: HttpMessageRecord) => {
    setManualDraft({
      method: msg.method,
      uri: msg.uri,
      headersText: msg.requestHeaders.map((h) => `${h.name}: ${h.value}`).join("\n"),
      body: msg.requestBody,
    });
    setManualEditorOpen(true);
  }, []);

  const siteTree = useMemo(
    () => buildSiteTree(messages, alerts, scopeHosts),
    [messages, alerts, scopeHosts]
  );

  const value: ZapContextValue = {
    activeTab,
    setActiveTab,
    darkMode,
    toggleDarkMode,
    consentAccepted,
    requiresAccessKey,
    accessKeyUnlocked,
    acceptAuthorizationGate,
    buildWorkbenchHeaders,
    messages,
    alerts,
    siteTree,
    scopeHosts,
    toggleHostScope,
    selectedMessageId,
    setSelectedMessageId,
    selectedAlertId,
    setSelectedAlertId,
    selectedSiteFilter,
    setSelectedSiteFilter,
    contextConfig,
    setContextConfig,
    policies,
    updatePolicyRule,
    passiveRules,
    togglePassiveRule,
    autoTagRules,
    toggleAutoTagRule,
    addAutoTagRule,
    discoveredParams,
    httpSessions,
    setActiveSession,
    breakEnabled,
    setBreakEnabled,
    breakpointRules,
    addBreakpointRule,
    toggleBreakpointRule,
    deleteBreakpointRule,
    pendingBreakpoint,
    submitBreakpointContinue,
    dropPendingBreakpoint,
    updateMessageNote,
    updateMessageTags,
    purgeSession,
    updateAlert,
    addManualAlert,
    deleteAlert,
    manualEditorOpen,
    setManualEditorOpen,
    manualDraft,
    setManualDraft,
    openResendInEditor,
    sendManualRequest,
    isScanning,
    scanStatusText,
    scanError,
    crawlErrors,
    activeScanJobs,
    runAutomatedScan,
    runActiveScanOnly,
    cancelCurrentScan,
    stopActiveScan,
    reportModalOpen,
    setReportModalOpen,
  };

  return <ZapContext.Provider value={value}>{children}</ZapContext.Provider>;
}

export function useZap() {
  const ctx = useContext(ZapContext);
  if (!ctx) throw new Error("useZap must be used inside ZapProvider");
  return ctx;
}
