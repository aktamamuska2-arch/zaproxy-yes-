import crypto from "node:crypto";
import { HttpHeaderEntry, ZapAlert } from "../types";

export const ENGINE_VERSION = "AppSec-Engine/2.0.0";

export interface RuleStandardMetadata {
  owaspTop10: string;
  asvs: string;
  cvssVector: string;
  cvssScore: number;
}

export const RULE_METADATA_MAP: Record<number, RuleStandardMetadata> = {
  40018: {
    owaspTop10: "A03:2021-Injection",
    asvs: "V5.3.4",
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
    cvssScore: 9.4,
  },
  40012: {
    owaspTop10: "A03:2021-Injection",
    asvs: "V5.3.3",
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    cvssScore: 6.1,
  },
  6: {
    owaspTop10: "A01:2021-Broken Access Control",
    asvs: "V12.3.1",
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    cvssScore: 7.5,
  },
  90019: {
    owaspTop10: "A03:2021-Injection",
    asvs: "V5.2.1",
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    cvssScore: 10.0,
  },
  90020: {
    owaspTop10: "A03:2021-Injection",
    asvs: "V5.3.8",
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    cvssScore: 9.8,
  },
  20019: {
    owaspTop10: "A01:2021-Broken Access Control",
    asvs: "V5.1.5",
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    cvssScore: 6.1,
  },
  10038: {
    owaspTop10: "A05:2021-Security Misconfiguration",
    asvs: "V14.4.3",
    cvssVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
    cvssScore: 4.2,
  },
  10020: {
    owaspTop10: "A05:2021-Security Misconfiguration",
    asvs: "V14.4.7",
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    cvssScore: 4.3,
  },
  10021: {
    owaspTop10: "A05:2021-Security Misconfiguration",
    asvs: "V14.4.4",
    cvssVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
    cvssScore: 3.1,
  },
  10035: {
    owaspTop10: "A02:2021-Cryptographic Failures",
    asvs: "V9.1.1",
    cvssVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    cvssScore: 3.7,
  },
  10010: {
    owaspTop10: "A05:2021-Security Misconfiguration",
    asvs: "V3.4.2",
    cvssVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
    cvssScore: 3.1,
  },
  10054: {
    owaspTop10: "A01:2021-Broken Access Control",
    asvs: "V3.4.3",
    cvssVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
    cvssScore: 3.1,
  },
  10036: {
    owaspTop10: "A05:2021-Security Misconfiguration",
    asvs: "V14.3.3",
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    cvssScore: 5.3,
  },
  10202: {
    owaspTop10: "A01:2021-Broken Access Control",
    asvs: "V4.2.2",
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    cvssScore: 4.3,
  },
  10027: {
    owaspTop10: "A05:2021-Security Misconfiguration",
    asvs: "V14.3.3",
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    cvssScore: 3.7,
  },
};

function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export function buildCurlReplay(
  method: string,
  uri: string,
  headers: HttpHeaderEntry[] = [],
  body = ""
): string {
  const parts = [`curl -i -s -X ${method.toUpperCase()}`, shellSingleQuote(uri)];
  for (const h of headers) {
    if (!h.name) continue;
    const lower = h.name.toLowerCase();
    const safeVal =
      lower === "authorization" || lower === "cookie" || lower === "x-api-key"
        ? "[REDACTED]"
        : h.value;
    parts.push(`-H ${shellSingleQuote(`${h.name}: ${safeVal}`)}`);
  }
  if (body && method.toUpperCase() !== "GET" && method.toUpperCase() !== "HEAD") {
    parts.push(`--data-raw ${shellSingleQuote(body.slice(0, 1000))}`);
  }
  return parts.join(" ");
}

export function computeArtifactHash(content: string): string {
  return crypto.createHash("sha256").update(content, "utf8").digest("hex");
}

export function buildRootCauseKey(
  pluginId: number,
  method: string,
  uri: string,
  param: string
): string {
  try {
    const parsed = new URL(uri);
    const normalizedPath = parsed.pathname.replace(/\/\d+(?=\/|$)/g, "/{id}");
    return `${pluginId}:${method.toUpperCase()}:${parsed.origin}${normalizedPath}:${param || "*"}`;
  } catch {
    return `${pluginId}:${method.toUpperCase()}:${uri}:${param || "*"}`;
  }
}

export function deduplicateAndGroupAlerts<
  T extends Omit<ZapAlert, "historyId"> & { historyId?: number }
>(alerts: T[]): T[] {
  const groups = new Map<string, T>();

  for (const alert of alerts) {
    const key =
      alert.rootCauseKey ||
      buildRootCauseKey(alert.pluginId, alert.method, alert.uri, alert.param);
    const existing = groups.get(key);
    const inst = {
      uri: alert.uri,
      method: alert.method,
      param: alert.param,
      attack: alert.attack,
      evidence: alert.evidence,
    };

    if (!existing) {
      groups.set(key, {
        ...alert,
        rootCauseKey: key,
        instances: alert.instances && alert.instances.length > 0 ? alert.instances : [inst],
      });
    } else {
      const existingInstances = existing.instances || [];
      const alreadyRecorded = existingInstances.some(
        (i) => i.uri === inst.uri && i.param === inst.param && i.attack === inst.attack
      );
      if (!alreadyRecorded) {
        existingInstances.push(inst);
      }

      // Promote to CONFIRMED if any grouped instance is confirmed
      const upgradeConfirmation =
        alert.verificationStatus === "CONFIRMED" &&
        existing.verificationStatus !== "CONFIRMED";

      groups.set(key, {
        ...existing,
        ...(upgradeConfirmation
          ? {
              verificationStatus: alert.verificationStatus,
              confidence: alert.confidence,
              attack: alert.attack,
              evidence: alert.evidence,
              otherInfo: alert.otherInfo,
              curlReplay: alert.curlReplay,
              artifactHash: alert.artifactHash,
            }
          : {}),
        instances: existingInstances,
      });
    }
  }

  return Array.from(groups.values());
}
