"use client";

import React, {
  createContext,
  useCallback,
  useContext,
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

interface ZapContextValue {
  activeTab: WorkbenchTab;
  setActiveTab: (tab: WorkbenchTab) => void;
  darkMode: boolean;
  toggleDarkMode: () => void;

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

  // Spider & Active Scan
  isScanning: boolean;
  scanStatusText: string;
  scanError: string | null;
  activeScanJobs: ActiveScanJob[];
  runAutomatedScan: (targetUrl: string, policyId: string, runActive: boolean) => Promise<void>;
  runActiveScanOnly: (targetUrl: string, policyId: string) => Promise<void>;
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

  const [messages, setMessages] = useState<HttpMessageRecord[]>([]);
  const [alerts, setAlerts] = useState<ZapAlert[]>([]);
  const [scopeHosts, setScopeHosts] = useState<Record<string, boolean>>({});
  const [selectedMessageId, setSelectedMessageId] = useState<number | null>(null);
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);
  const [selectedSiteFilter, setSelectedSiteFilter] = useState<string | null>(null);

  const [contextConfig, setContextConfig] = useState<ContextConfig>(DEFAULT_CONTEXT);
  const [policies, setPolicies] = useState<ScanPolicy[]>(DEFAULT_SCAN_POLICIES);
  const [passiveRules, setPassiveRules] = useState<PassiveRuleConfig[]>(DEFAULT_PASSIVE_RULES);
  const [autoTagRules, setAutoTagRules] = useState<AutoTagRule[]>(DEFAULT_AUTO_TAG_RULES);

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
    headersText: "User-Agent: ZAP/2.16.0\nAccept: text/html,application/json",
    body: "",
  });

  const [isScanning, setIsScanning] = useState(false);
  const [scanStatusText, setScanStatusText] = useState("");
  const [scanError, setScanError] = useState<string | null>(null);
  const [activeScanJobs, setActiveScanJobs] = useState<ActiveScanJob[]>([]);
  const [reportModalOpen, setReportModalOpen] = useState(false);

  const nextIdRef = useRef(1);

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

      // Run passive scan on all newly ingested messages
      const passiveAlerts: ZapAlert[] = [];
      for (const msg of stamped) {
        const found = runPassiveScanOnMessage(
          msg,
          passiveRules,
          contextConfig.antiCsrfTokens
        );
        passiveAlerts.push(...found);
      }

      if (passiveAlerts.length > 0) {
        setAlerts((prev) => {
          const map = new Map(prev.map((a) => [a.id, a]));
          for (const a of passiveAlerts) {
            if (!map.has(a.id)) {
              map.set(a.id, a);
            }
          }
          return Array.from(map.values());
        });
      }

      // Extract parameters & sessions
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
            // ignore invalid regex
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
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...params,
          historyType: "MANUAL",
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
    [ingestMessages]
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
      await executeAndIngest({
        ...edited,
        followRedirects,
      });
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
      candidateMessages: HttpMessageRecord[]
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

      const initialJob: ActiveScanJob = {
        id: jobId,
        targetUrl,
        policyId: policy.id,
        policyName: policy.name,
        status: "RUNNING",
        progress: 15,
        startedAt,
        requestsSent: 0,
        alertsRaised: 0,
        currentPlugin: policy.rules[0]?.name || "Initializing",
        pluginProgress: policy.rules
          .filter((r) => r.threshold !== "OFF")
          .map((r, idx) => ({
            pluginId: r.id,
            name: r.name,
            category: r.category,
            status: idx === 0 ? "RUNNING" : "PENDING",
            requests: 0,
            alerts: 0,
            durationMs: 0,
          })),
      };

      setActiveScanJobs((prev) => [initialJob, ...prev]);

      const res = await fetch("/api/zap/ascan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ policy, targets }),
      });
      const data = await res.json();
      if (!res.ok) {
        setActiveScanJobs((prev) =>
          prev.map((j) =>
            j.id === jobId
              ? { ...j, status: "STOPPED", finishedAt: new Date().toISOString() }
              : j
          )
        );
        throw new Error(data.error || "Active scan failed");
      }

      const probeMessages = ingestMessages(data.messages || []);
      const firstProbeId = probeMessages[0]?.id ?? matchingMessages[0]?.id ?? 1;

      const raisedAlerts: ZapAlert[] = (data.alerts || []).map(
        (a: Omit<ZapAlert, "historyId">) => {
          const matchingMsg = probeMessages.find(
            (m) => m.uri.startsWith(a.uri.split("?")[0]) && m.method === a.method
          );
          return {
            ...a,
            historyId: matchingMsg?.id ?? firstProbeId,
          };
        }
      );

      if (raisedAlerts.length > 0) {
        setAlerts((prev) => {
          const map = new Map(prev.map((a) => [a.id, a]));
          for (const a of raisedAlerts) {
            map.set(a.id, a);
          }
          return Array.from(map.values());
        });
      }

      setActiveScanJobs((prev) =>
        prev.map((j) =>
          j.id === jobId
            ? {
                ...j,
                status: "COMPLETED",
                progress: 100,
                finishedAt: new Date().toISOString(),
                requestsSent: data.requestsSent || 0,
                alertsRaised: raisedAlerts.length,
                currentPlugin: "Completed",
                pluginProgress: data.pluginStats || j.pluginProgress,
              }
            : j
        )
      );
    },
    [ingestMessages, policies]
  );

  const runAutomatedScan = useCallback(
    async (targetUrl: string, policyId: string, runActive: boolean) => {
      setIsScanning(true);
      setScanError(null);
      setScanStatusText("Spidering target URLs and discovering input vectors...");

      try {
        const spiderRes = await fetch("/api/zap/spider", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ targetUrl, maxPages: 25, maxDepth: 3 }),
        });
        const spiderData = await spiderRes.json();
        if (!spiderRes.ok) {
          throw new Error(spiderData.error || "Spider failed");
        }

        const crawled = ingestMessages(spiderData.messages || []);
        setScanStatusText(
          `Spider complete (${crawled.length} endpoints). ${
            runActive ? "Running active scan probes..." : "Passive analysis complete."
          }`
        );

        if (runActive) {
          await runActiveScanInternal(targetUrl, policyId, crawled);
          setScanStatusText("Automated scan complete.");
        }
      } catch (err) {
        setScanError(err instanceof Error ? err.message : "Scan failed");
        setScanStatusText("");
      } finally {
        setIsScanning(false);
      }
    },
    [ingestMessages, runActiveScanInternal]
  );

  const runActiveScanOnly = useCallback(
    async (targetUrl: string, policyId: string) => {
      setIsScanning(true);
      setScanError(null);
      setScanStatusText(`Running active scan against ${targetUrl}...`);
      try {
        await runActiveScanInternal(targetUrl, policyId, messages);
        setScanStatusText("Active scan complete.");
        setActiveTab("ascan");
      } catch (err) {
        setScanError(err instanceof Error ? err.message : "Active scan failed");
        setScanStatusText("");
      } finally {
        setIsScanning(false);
      }
    },
    [messages, runActiveScanInternal]
  );

  const stopActiveScan = useCallback((jobId: string) => {
    setActiveScanJobs((prev) =>
      prev.map((j) =>
        j.id === jobId
          ? { ...j, status: "STOPPED", finishedAt: new Date().toISOString() }
          : j
      )
    );
  }, []);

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
    setMessages([]);
    setAlerts([]);
    setDiscoveredParams([]);
    setHttpSessions([]);
    setActiveScanJobs([]);
    setSelectedMessageId(null);
    setSelectedAlertId(null);
    setSelectedSiteFilter(null);
    nextIdRef.current = 1;
  }, []);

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
      const id = buildAlertId(99999, input.method, input.uri, input.param) + `:${Date.now()}`;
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
        otherInfo: "Raised manually in ZAP Workbench.",
        solution: input.solution,
        reference: "",
        cweId: input.cweId,
        wascId: 0,
        historyId: selectedMessageId || 0,
        tags: input.cweId > 0 ? { [`CWE-${input.cweId}`]: `https://cwe.mitre.org/data/definitions/${input.cweId}.html` } : {},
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
    activeScanJobs,
    runAutomatedScan,
    runActiveScanOnly,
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
