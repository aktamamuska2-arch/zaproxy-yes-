import fs from "node:fs/promises";
import path from "node:path";
import { ScanDiffResult, ScanRunRecord, ZapAlert } from "./types";

const DATA_DIR = path.join(process.cwd(), ".data");
const RUNS_FILE = path.join(DATA_DIR, "scan-runs.json");
const MAX_STORED_RUNS = 30;

export async function listScanRuns(): Promise<ScanRunRecord[]> {
  try {
    const raw = await fs.readFile(RUNS_FILE, "utf8");
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as ScanRunRecord[]) : [];
  } catch {
    return [];
  }
}

export async function saveScanRun(run: ScanRunRecord): Promise<void> {
  try {
    await fs.mkdir(DATA_DIR, { recursive: true });
    const existing = await listScanRuns();
    const updated = [run, ...existing.filter((r) => r.runId !== run.runId)].slice(
      0,
      MAX_STORED_RUNS
    );
    const tmpFile = `${RUNS_FILE}.${Date.now()}.tmp`;
    await fs.writeFile(tmpFile, JSON.stringify(updated, null, 2), "utf8");
    await fs.rename(tmpFile, RUNS_FILE);
  } catch {
    // Non-fatal in read-only filesystems
  }
}

export async function deleteScanRun(runId: string): Promise<void> {
  try {
    const existing = await listScanRuns();
    const filtered = existing.filter((r) => r.runId !== runId);
    await fs.mkdir(DATA_DIR, { recursive: true });
    await fs.writeFile(RUNS_FILE, JSON.stringify(filtered, null, 2), "utf8");
  } catch {
    // ignore
  }
}

function alertDiffKey(a: Omit<ZapAlert, "historyId">): string {
  return a.rootCauseKey || `${a.pluginId}:${a.method}:${a.uri}:${a.param}`;
}

export function computeScanDiff(
  baseline: ScanRunRecord,
  current: ScanRunRecord
): ScanDiffResult {
  const baseActive = baseline.alerts.filter((a) => a.confidence > 0);
  const currActive = current.alerts.filter((a) => a.confidence > 0);

  const baseMap = new Map(baseActive.map((a) => [alertDiffKey(a), a]));
  const currMap = new Map(currActive.map((a) => [alertDiffKey(a), a]));

  const newAlerts: Omit<ZapAlert, "historyId">[] = [];
  const unchangedAlerts: Omit<ZapAlert, "historyId">[] = [];
  const fixedAlerts: Omit<ZapAlert, "historyId">[] = [];
  const regressions: Omit<ZapAlert, "historyId">[] = [];

  for (const [k, alert] of currMap.entries()) {
    if (!baseMap.has(k)) {
      newAlerts.push(alert);
      if (alert.risk === 3 && alert.verificationStatus === "CONFIRMED") {
        regressions.push(alert);
      }
    } else {
      unchangedAlerts.push(alert);
    }
  }

  for (const [k, alert] of baseMap.entries()) {
    if (!currMap.has(k)) {
      fixedAlerts.push(alert);
    }
  }

  const confirmedNewHigh = newAlerts.filter(
    (a) => a.risk === 3 && a.verificationStatus === "CONFIRMED"
  );
  const qualityGatePassed = confirmedNewHigh.length === 0;
  const qualityGateReason = qualityGatePassed
    ? `Quality Gate PASSED: 0 new confirmed High-risk findings (${newAlerts.length} new total, ${fixedAlerts.length} fixed).`
    : `Quality Gate FAILED: ${confirmedNewHigh.length} new confirmed High-risk finding(s) introduced since baseline run ${baseline.runId}.`;

  return {
    baselineRunId: baseline.runId,
    currentRunId: current.runId,
    newAlerts,
    fixedAlerts,
    unchangedAlerts,
    regressions,
    qualityGatePassed,
    qualityGateReason,
  };
}
