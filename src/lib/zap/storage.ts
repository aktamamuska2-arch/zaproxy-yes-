import {
  ActiveScanJob,
  AutoTagRule,
  BreakpointRule,
  ContextConfig,
  DiscoveredParam,
  HttpMessageRecord,
  HttpSessionEntry,
  PassiveRuleConfig,
  ScanPolicy,
  ZapAlert,
} from "./types";

const STORAGE_KEY = "appsec_workbench_session_v1";
const CONSENT_KEY = "appsec_workbench_consent_v1";
const MAX_PERSISTED_MESSAGES = 200;
const MAX_PERSISTED_BODY_CHARS = 16_000;

export interface PersistedSession {
  messages: HttpMessageRecord[];
  alerts: ZapAlert[];
  scopeHosts: Record<string, boolean>;
  contextConfig: ContextConfig;
  policies: ScanPolicy[];
  passiveRules: PassiveRuleConfig[];
  autoTagRules: AutoTagRule[];
  breakpointRules: BreakpointRule[];
  discoveredParams: DiscoveredParam[];
  httpSessions: HttpSessionEntry[];
  activeScanJobs: ActiveScanJob[];
  nextId: number;
}

export function loadConsentAccepted(): boolean {
  if (typeof window === "undefined") return false;
  try {
    return window.localStorage.getItem(CONSENT_KEY) === "authorized";
  } catch {
    return false;
  }
}

export function saveConsentAccepted(accepted: boolean): void {
  if (typeof window === "undefined") return;
  try {
    if (accepted) {
      window.localStorage.setItem(CONSENT_KEY, "authorized");
    } else {
      window.localStorage.removeItem(CONSENT_KEY);
    }
  } catch {
    // ignore storage quota errors
  }
}

export function loadPersistedSession(): Partial<PersistedSession> | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<PersistedSession>;
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

export function savePersistedSession(session: PersistedSession): void {
  if (typeof window === "undefined") return;
  try {
    const trimmedMessages = session.messages
      .slice(-MAX_PERSISTED_MESSAGES)
      .map((m) => ({
        ...m,
        responseBody:
          m.responseBody.length > MAX_PERSISTED_BODY_CHARS
            ? m.responseBody.slice(0, MAX_PERSISTED_BODY_CHARS) + "\n...[truncated in storage]"
            : m.responseBody,
      }));

    const payload: PersistedSession = {
      ...session,
      messages: trimmedMessages,
      activeScanJobs: session.activeScanJobs.slice(0, 20),
    };
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(payload));
  } catch {
    // Ignore storage quota overflow gracefully
  }
}

export function clearPersistedSession(): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // ignore
  }
}
