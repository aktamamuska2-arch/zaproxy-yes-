import { HttpMessageRecord, RiskLevel, SiteTreeNode, ZapAlert } from "./types";

function emptyCounts(): Record<RiskLevel, number> {
  return { 0: 0, 1: 0, 2: 0, 3: 0 };
}

export function buildSiteTree(
  messages: HttpMessageRecord[],
  alerts: ZapAlert[],
  scopeHosts: Record<string, boolean>
): SiteTreeNode[] {
  const hostMap = new Map<string, SiteTreeNode>();

  const alertsByHistoryId = new Map<number, ZapAlert[]>();
  for (const alert of alerts) {
    if (alert.confidence === 0) continue; // Ignore false positives in tree counts
    const list = alertsByHistoryId.get(alert.historyId) || [];
    list.push(alert);
    alertsByHistoryId.set(alert.historyId, list);
  }

  for (const msg of messages) {
    let parsed: URL;
    try {
      parsed = new URL(msg.uri);
    } catch {
      continue;
    }

    const hostKey = `${parsed.protocol}//${parsed.host}`;
    let hostNode = hostMap.get(hostKey);
    if (!hostNode) {
      hostNode = {
        id: hostKey,
        name: hostKey,
        fullUri: hostKey,
        host: parsed.host,
        isHost: true,
        isLeaf: false,
        inScope: scopeHosts[hostKey] ?? true,
        historyIds: [],
        alertCounts: emptyCounts(),
        children: [],
      };
      hostMap.set(hostKey, hostNode);
    }

    const segments = parsed.pathname.split("/").filter(Boolean);
    let current = hostNode;

    if (segments.length === 0) {
      const leafLabel = `${msg.method}:/`;
      let leaf = current.children.find((c) => c.name === leafLabel);
      if (!leaf) {
        leaf = {
          id: `${hostKey}/${leafLabel}`,
          name: leafLabel,
          fullUri: msg.uri,
          host: parsed.host,
          isHost: false,
          isLeaf: true,
          method: msg.method,
          inScope: current.inScope,
          historyIds: [],
          alertCounts: emptyCounts(),
          children: [],
        };
        current.children.push(leaf);
      }
      leaf.historyIds.push(msg.id);
    } else {
      for (let i = 0; i < segments.length; i++) {
        const seg = segments[i];
        const isLast = i === segments.length - 1;
        const paramKeys = Array.from(parsed.searchParams.keys());
        const suffix =
          isLast && paramKeys.length > 0 ? ` (${paramKeys.join(",")})` : "";
        const nodeLabel = isLast ? `${msg.method}:${seg}${suffix}` : seg;
        const pathPrefix = `${hostKey}/${segments.slice(0, i + 1).join("/")}`;
        const nodeId = isLast ? `${pathPrefix}:${msg.method}${suffix}` : pathPrefix;

        let child = current.children.find((c) => c.id === nodeId);
        if (!child) {
          child = {
            id: nodeId,
            name: nodeLabel,
            fullUri: isLast ? msg.uri : pathPrefix,
            host: parsed.host,
            isHost: false,
            isLeaf: isLast,
            method: isLast ? msg.method : undefined,
            inScope: hostNode.inScope,
            historyIds: [],
            alertCounts: emptyCounts(),
            children: [],
          };
          current.children.push(child);
        }
        if (isLast) {
          child.historyIds.push(msg.id);
        }
        current = child;
      }
    }
  }

  // Propagate alert counts bottom-up
  const computeCounts = (node: SiteTreeNode): Record<RiskLevel, number> => {
    const counts = emptyCounts();
    const seenAlertKeys = new Set<string>();

    for (const hid of node.historyIds) {
      for (const a of alertsByHistoryId.get(hid) || []) {
        const key = `${a.pluginId}:${a.uri}:${a.param}`;
        if (!seenAlertKeys.has(key)) {
          seenAlertKeys.add(key);
          counts[a.risk] += 1;
        }
      }
    }

    for (const child of node.children) {
      const childCounts = computeCounts(child);
      counts[0] += childCounts[0];
      counts[1] += childCounts[1];
      counts[2] += childCounts[2];
      counts[3] += childCounts[3];
    }

    node.children.sort((a, b) => {
      if (a.isLeaf !== b.isLeaf) return a.isLeaf ? 1 : -1;
      return a.name.localeCompare(b.name);
    });

    node.alertCounts = counts;
    return counts;
  };

  const roots = Array.from(hostMap.values()).sort((a, b) =>
    a.name.localeCompare(b.name)
  );
  for (const root of roots) {
    computeCounts(root);
  }
  return roots;
}
