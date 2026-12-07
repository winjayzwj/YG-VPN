import {
  isIPv6Literal,
  isPublicHost,
  stripHostBrackets,
} from "./net-guard.js";
import type {
  NodeProbeResult,
  NodeRow,
  RelayConfig,
  SubscriptionProxyNodeView,
  SubscriptionProxyProbeResult,
} from "./types.js";
import {
  extractWGEndpoint,
  formatRFC3339,
  normalizeProtocolName,
  stripBom,
} from "./validation.js";

export interface NodeProbeTarget {
  hostname: string;
  port: number;
  protocol: string;
  source: "extra_proxy" | "endpoint" | "relay" | "fallback_port";
}

export interface TcpProbeResult {
  ok: boolean;
  latencyMs: number | null;
  error?: string;
}

export type TcpProbeFn = (
  hostname: string,
  port: number,
  timeoutMs: number
) => Promise<TcpProbeResult>;

const DEFAULT_TARGET_TIMEOUT_MS = 3500;
const TOTAL_PROBE_BUDGET_MS = 6500;
const MIN_REMAINING_BUDGET_MS = 800;
const MAX_PROBE_TARGETS = 3;
const FALLBACK_TCP_PORTS: readonly { port: number; protocol: string }[] = [
  { port: 443, protocol: "TCP:443" },
  { port: 22, protocol: "SSH" },
  { port: 80, protocol: "TCP:80" },
];

const UDP_ONLY_PROTOCOLS = new Set([
  "hysteria",
  "hysteria2",
  "hy2",
  "tuic",
  "wireguard",
  "wg",
]);

export function isPublicProbeHost(rawHost: string): boolean {
  return isPublicHost(rawHost);
}

function isAllowedProbePort(port: number | null | undefined): port is number {
  return (
    typeof port === "number" &&
    Number.isInteger(port) &&
    port >= 1 &&
    port <= 65535 &&
    port !== 25
  );
}

export function formatHostPort(hostname: string, port: number): string {
  const clean = stripHostBrackets(hostname);
  return isIPv6Literal(clean) ? `[${clean}]:${port}` : `${clean}:${port}`;
}

interface ParsedExtraProxyItem {
  type: string;
  server: string;
  port: number;
  network: string;
}

function parseExtraProxyItems(extraYAML: string): ParsedExtraProxyItem[] {
  const items: ParsedExtraProxyItem[] = [];
  let current: ParsedExtraProxyItem | null = null;

  const flush = (): void => {
    if (current && (current.server || current.type || current.port)) {
      items.push(current);
    }
    current = null;
  };

  for (const rawLine of stripBom(extraYAML).replace(/\r\n/g, "\n").split("\n")) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }

    const isItemStart = /^\s*-\s+/.test(rawLine);
    let lineBody = trimmed;
    if (isItemStart) {
      flush();
      current = { type: "", server: "", port: 0, network: "" };
      lineBody = trimmed.replace(/^-\s+/, "");
    } else if (!current) {
      continue;
    }

    const colonIdx = lineBody.indexOf(":");
    if (colonIdx === -1) {
      continue;
    }
    const key = lineBody.slice(0, colonIdx).trim().toLowerCase();
    const val = lineBody
      .slice(colonIdx + 1)
      .trim()
      .replace(/^["']+|["']+$/g, "");

    if (key === "type" && !current.type) {
      current.type = val.toLowerCase();
    } else if (key === "server" && !current.server) {
      current.server = stripHostBrackets(val);
    } else if (key === "port" && current.port === 0) {
      const p = Number(val);
      if (Number.isInteger(p) && p >= 1 && p <= 65535) {
        current.port = p;
      }
    } else if (key === "network" && !current.network) {
      current.network = val.toLowerCase();
    }
  }
  flush();
  return items;
}

function parseRelayObject(raw: unknown): RelayConfig | null {
  if (!raw) return null;
  let obj: unknown = raw;
  if (typeof raw === "string") {
    try {
      obj = JSON.parse(raw);
    } catch {
      return null;
    }
  }
  if (typeof obj !== "object" || obj === null || Array.isArray(obj)) {
    return null;
  }
  const rec = obj as Record<string, unknown>;
  const host = typeof rec["host"] === "string" ? stripHostBrackets(rec["host"]) : "";
  const user = typeof rec["user"] === "string" ? rec["user"].trim() : "";
  if (!host) return null;
  const portRaw = rec["port"];
  const port =
    typeof portRaw === "number" && Number.isInteger(portRaw)
      ? portRaw
      : typeof portRaw === "string" && /^\d+$/.test(portRaw.trim())
        ? Number(portRaw.trim())
        : 22;
  return { host, user, port };
}

function preferIPv4AndDomainOrder(hosts: readonly string[]): string[] {
  const v4OrDomain: string[] = [];
  const v6: string[] = [];
  const seen = new Set<string>();
  for (const raw of hosts) {
    const clean = stripHostBrackets(raw);
    if (!clean || !isPublicProbeHost(clean)) continue;
    const key = clean.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    if (isIPv6Literal(clean)) {
      v6.push(clean);
    } else {
      v4OrDomain.push(clean);
    }
  }
  return [...v4OrDomain, ...v6];
}

export function extractNodeProbeTargets(node: NodeRow): NodeProbeTarget[] {
  const primaryTcp: NodeProbeTarget[] = [];
  const fallbackHosts: string[] = [];

  // 1. Parse all extra proxy items (prioritize TCP protocols, IPv4/domain before IPv6)
  if (node.extra_proxies_yaml && node.extra_proxies_yaml.trim() !== "") {
    const items = parseExtraProxyItems(node.extra_proxies_yaml);
    const tcpItems: NodeProbeTarget[] = [];
    for (const item of items) {
      if (!item.server) continue;
      fallbackHosts.push(item.server);
      const isUdpOnly =
        UDP_ONLY_PROTOCOLS.has(item.type) || item.network === "udp";
      if (!isUdpOnly && isAllowedProbePort(item.port)) {
        tcpItems.push({
          hostname: item.server,
          port: item.port,
          protocol: normalizeProtocolName(item.type) || "TCP",
          source: "extra_proxy",
        });
      }
    }
    tcpItems.sort((a, b) => {
      const aV6 = isIPv6Literal(a.hostname) ? 1 : 0;
      const bV6 = isIPv6Literal(b.hostname) ? 1 : 0;
      return aV6 - bV6;
    });
    primaryTcp.push(...tcpItems);
  }

  // 2. Collect WireGuard endpoint host (UDP only, used as fallback host)
  const wgEndpoint =
    node.wireguard_config && node.wireguard_config.trim() !== ""
      ? extractWGEndpoint(node.wireguard_config)
      : { host: "", port: 0 };

  // 3. Explicit endpoint_host + endpoint_port when not a UDP-only WireGuard/Hysteria endpoint
  const epHost = stripHostBrackets(node.endpoint_host ?? "");
  const epPort =
    node.endpoint_port === null || node.endpoint_port === undefined
      ? null
      : Number(node.endpoint_port);
  const protoLower = (node.protocol_type ?? "").trim().toLowerCase();
  const isWgEndpointPort =
    wgEndpoint.port > 0 && epPort !== null && epPort === wgEndpoint.port;
  const isUdpOnlyProtoType = UDP_ONLY_PROTOCOLS.has(protoLower);

  if (
    epHost &&
    isAllowedProbePort(epPort) &&
    !isUdpOnlyProtoType &&
    !isWgEndpointPort
  ) {
    primaryTcp.push({
      hostname: epHost,
      port: epPort,
      protocol: normalizeProtocolName(node.protocol_type ?? "") || "TCP",
      source: "endpoint",
    });
  }

  // 4. SSH relay endpoint (TCP 22 or custom SSH port)
  const relay = parseRelayObject(node.relay_json);
  if (relay && isAllowedProbePort(relay.port ?? 22)) {
    primaryTcp.push({
      hostname: relay.host,
      port: relay.port ?? 22,
      protocol: "SSH",
      source: "relay",
    });
    fallbackHosts.push(relay.host);
  }

  // Collect fallback host candidates in priority order
  if (node.exit_ip) fallbackHosts.unshift(node.exit_ip);
  if (epHost) fallbackHosts.push(epHost);
  if (wgEndpoint.host) fallbackHosts.push(wgEndpoint.host);

  const deduped: NodeProbeTarget[] = [];
  const seenKey = new Set<string>();
  const pushTarget = (t: NodeProbeTarget): void => {
    if (deduped.length >= MAX_PROBE_TARGETS) return;
    const hostname = stripHostBrackets(t.hostname);
    if (!isPublicProbeHost(hostname) || !isAllowedProbePort(t.port)) return;
    const key = `${hostname.toLowerCase()}:${t.port}`;
    if (seenKey.has(key)) return;
    seenKey.add(key);
    deduped.push({ ...t, hostname });
  };

  for (const t of primaryTcp) {
    pushTarget(t);
  }

  // 5. Pure WireGuard / UDP-only fallback: probe common open TCP ports (443, 22, 80) on node host
  if (deduped.length === 0) {
    const orderedHosts = preferIPv4AndDomainOrder(fallbackHosts);
    const primaryHost = orderedHosts[0];
    if (primaryHost) {
      for (const fb of FALLBACK_TCP_PORTS) {
        pushTarget({
          hostname: primaryHost,
          port: fb.port,
          protocol: fb.protocol,
          source: "fallback_port",
        });
      }
    }
  }

  return deduped;
}

function summarizeProbeError(err: unknown): string {
  const msg = err instanceof Error ? err.message : String(err ?? "");
  const lower = msg.toLowerCase();
  if (lower.includes("timeout") || lower.includes("timed out")) {
    return "连接超时";
  }
  if (lower.includes("refused") || lower.includes("econnrefused")) {
    return "目标端口拒绝连接";
  }
  if (lower.includes("dns") || lower.includes("enotfound") || lower.includes("resolve")) {
    return "域名解析失败";
  }
  if (lower.includes("prohibited") || lower.includes("proxy request failed")) {
    return "目标地址不可访问";
  }
  return msg.trim().slice(0, 120) || "连接失败";
}

async function probeViaNodeNet(
  hostname: string,
  port: number,
  timeoutMs: number
): Promise<TcpProbeResult> {
  const net = await import("node:net");
  return new Promise<TcpProbeResult>((resolve) => {
    let settled = false;
    const start = Date.now();
    const socket = net.createConnection({ host: hostname, port });
    const done = (result: TcpProbeResult): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.removeAllListeners();
      socket.destroy();
      resolve(result);
    };
    const timer = setTimeout(() => {
      done({ ok: false, latencyMs: null, error: "连接超时" });
    }, timeoutMs);

    socket.once("connect", () => {
      const latencyMs = Math.max(1, Math.round(Date.now() - start));
      done({ ok: true, latencyMs });
    });
    socket.once("error", (err) => {
      done({ ok: false, latencyMs: null, error: summarizeProbeError(err) });
    });
  });
}

export async function defaultTcpProbe(
  hostname: string,
  port: number,
  timeoutMs: number
): Promise<TcpProbeResult> {
  let connectFn:
    | ((
        address: { hostname: string; port: number },
        options?: { secureTransport?: string; allowHalfOpen: boolean }
      ) => Socket)
    | null = null;

  try {
    const mod = await import("cloudflare:sockets");
    if (typeof mod.connect === "function") {
      connectFn = mod.connect;
    }
  } catch {
    connectFn = null;
  }

  if (!connectFn) {
    return probeViaNodeNet(hostname, port, timeoutMs);
  }

  const start = Date.now();
  let socket: Socket | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;

  try {
    socket = connectFn(
      { hostname, port },
      { secureTransport: "off", allowHalfOpen: false }
    );
    socket.closed.catch(() => {});

    const timeoutPromise = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        reject(new Error("timeout"));
      }, timeoutMs);
    });

    await Promise.race([socket.opened, timeoutPromise]);
    const latencyMs = Math.max(1, Math.round(Date.now() - start));
    return { ok: true, latencyMs };
  } catch (err) {
    return {
      ok: false,
      latencyMs: null,
      error: summarizeProbeError(err),
    };
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
    if (socket) {
      await socket.close().catch(() => {});
    }
  }
}

export async function probeNodeLatency(
  node: NodeRow,
  options: {
    probeTcp?: TcpProbeFn;
    now?: () => Date;
    targetTimeoutMs?: number;
    totalBudgetMs?: number;
  } = {}
): Promise<NodeProbeResult> {
  const probeTcp = options.probeTcp ?? defaultTcpProbe;
  const nowFn = options.now ?? (() => new Date());
  const targetTimeoutMs = options.targetTimeoutMs ?? DEFAULT_TARGET_TIMEOUT_MS;
  const totalBudgetMs = options.totalBudgetMs ?? TOTAL_PROBE_BUDGET_MS;

  const targets = extractNodeProbeTargets(node);
  if (targets.length === 0) {
    return {
      nodeId: node.id,
      ok: false,
      latencyMs: null,
      target: null,
      protocol: null,
      method: "tcp",
      error: "节点未配置可探测的公网主机地址",
      probedAt: formatRFC3339(nowFn()),
    };
  }

  const deadline = Date.now() + totalBudgetMs;
  let lastError = "连接超时";
  let attemptedTarget: NodeProbeTarget = targets[0]!;

  for (const target of targets) {
    const remaining = deadline - Date.now();
    if (remaining < MIN_REMAINING_BUDGET_MS && target !== targets[0]) {
      break;
    }
    attemptedTarget = target;
    const effectiveTimeout = Math.max(
      MIN_REMAINING_BUDGET_MS,
      Math.min(targetTimeoutMs, remaining > 0 ? remaining : targetTimeoutMs)
    );
    const res = await probeTcp(target.hostname, target.port, effectiveTimeout);
    if (res.ok && res.latencyMs !== null && Number.isFinite(res.latencyMs)) {
      const clampedMs = Math.max(1, Math.min(60000, Math.round(res.latencyMs)));
      return {
        nodeId: node.id,
        ok: true,
        latencyMs: clampedMs,
        target: formatHostPort(target.hostname, target.port),
        protocol: target.protocol,
        method: "tcp",
        error: null,
        probedAt: formatRFC3339(nowFn()),
      };
    }
    if (res.error) {
      lastError = res.error;
    }
  }

  return {
    nodeId: node.id,
    ok: false,
    latencyMs: -1,
    target: formatHostPort(attemptedTarget.hostname, attemptedTarget.port),
    protocol: attemptedTarget.protocol,
    method: "tcp",
    error: lastError,
    probedAt: formatRFC3339(nowFn()),
  };
}

// ============================================================================
// Clash Subscription Proxy Extraction & Batched TCP Latency Probing
// ============================================================================

export const MAX_SUBSCRIPTION_PROXIES_LIST = 1000;
export const MAX_SUBSCRIPTION_PROBE_BATCH = 10;
const SUBSCRIPTION_PROBE_CONCURRENCY = 4;
const SUBSCRIPTION_PROBE_TARGET_TIMEOUT_MS = 3000;

interface RawProxyDraft {
  name: string;
  type: string;
  server: string;
  port: number | null;
  network: string;
}

function stripYamlInlineComment(raw: string): string {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && inDouble) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      if (inSingle && raw[i + 1] === "'") {
        i += 1;
        continue;
      }
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle && !inDouble && ch === "#") {
      if (i === 0 || raw[i - 1] === " " || raw[i - 1] === "\t") {
        return raw.slice(0, i);
      }
    }
  }
  return raw;
}

function unquoteYamlScalar(raw: string): string {
  const trimmed = stripYamlInlineComment(raw).trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    const inner = trimmed.slice(1, -1);
    let out = "";
    for (let i = 0; i < inner.length; i++) {
      const ch = inner[i]!;
      if (ch === "\\" && i + 1 < inner.length) {
        const next = inner[i + 1]!;
        if (next === "n") {
          out += "\n";
          i += 1;
        } else if (next === "r") {
          out += "\r";
          i += 1;
        } else if (next === "t") {
          out += "\t";
          i += 1;
        } else if (next === '"' || next === "\\" || next === "/") {
          out += next;
          i += 1;
        } else if (next === "u" && i + 5 < inner.length) {
          const hex = inner.slice(i + 2, i + 6);
          if (/^[0-9a-fA-F]{4}$/.test(hex)) {
            out += String.fromCharCode(parseInt(hex, 16));
            i += 5;
          } else {
            out += ch;
          }
        } else {
          out += next;
          i += 1;
        }
      } else {
        out += ch;
      }
    }
    return out.trim();
  }
  if (trimmed.length >= 2 && trimmed.startsWith("'") && trimmed.endsWith("'")) {
    return trimmed.slice(1, -1).replace(/''/g, "'").trim();
  }
  return trimmed;
}

function parsePortScalar(raw: string): number | null {
  const clean = unquoteYamlScalar(raw);
  if (!/^\d{1,5}$/.test(clean)) return null;
  const n = Number(clean);
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : null;
}

function splitTopLevelFlowItems(inner: string): string[] {
  const items: string[] = [];
  let start = 0;
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && inDouble) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      if (inSingle && inner[i + 1] === "'") {
        i += 1;
        continue;
      }
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (inSingle || inDouble) continue;
    if (ch === "{" || ch === "[") {
      depth += 1;
    } else if (ch === "}" || ch === "]") {
      depth = Math.max(0, depth - 1);
    } else if (ch === "," && depth === 0) {
      items.push(inner.slice(start, i));
      start = i + 1;
    }
  }
  items.push(inner.slice(start));
  return items;
}

function findFlowColonIndex(pair: string): number {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < pair.length; i++) {
    const ch = pair[i]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && inDouble) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      if (inSingle && pair[i + 1] === "'") {
        i += 1;
        continue;
      }
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle && !inDouble && ch === ":") {
      return i;
    }
  }
  return -1;
}

function applyProxyField(draft: RawProxyDraft, key: string, rawVal: string): void {
  const k = key.toLowerCase();
  if (k === "name" && !draft.name) {
    draft.name = unquoteYamlScalar(rawVal);
  } else if (k === "type" && !draft.type) {
    draft.type = unquoteYamlScalar(rawVal).toLowerCase();
  } else if (k === "server" && !draft.server) {
    draft.server = stripHostBrackets(unquoteYamlScalar(rawVal));
  } else if (k === "port" && draft.port === null) {
    draft.port = parsePortScalar(rawVal);
  } else if (k === "network" && !draft.network) {
    draft.network = unquoteYamlScalar(rawVal).toLowerCase();
  }
}

function parseFlowMappingProxy(rawFlow: string): RawProxyDraft | null {
  const trimmed = stripYamlInlineComment(rawFlow).trim();
  const openIdx = trimmed.indexOf("{");
  const closeIdx = trimmed.lastIndexOf("}");
  if (openIdx === -1 || closeIdx <= openIdx) return null;
  const inner = trimmed.slice(openIdx + 1, closeIdx);
  const draft: RawProxyDraft = {
    name: "",
    type: "",
    server: "",
    port: null,
    network: "",
  };
  for (const part of splitTopLevelFlowItems(inner)) {
    const colonIdx = findFlowColonIndex(part);
    if (colonIdx <= 0) continue;
    const key = unquoteYamlScalar(part.slice(0, colonIdx));
    const val = part.slice(colonIdx + 1).trim();
    if (key) {
      applyProxyField(draft, key, val);
    }
  }
  if (!draft.name && !draft.server && !draft.type) {
    return null;
  }
  return draft;
}

function countFlowBraceDelta(text: string): number {
  let delta = 0;
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && inDouble) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      if (inSingle && text[i + 1] === "'") {
        i += 1;
        continue;
      }
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (inSingle || inDouble) continue;
    if (ch === "#") {
      if (i === 0 || text[i - 1] === " " || text[i - 1] === "\t") {
        break;
      }
    }
    if (ch === "{") delta += 1;
    else if (ch === "}") delta -= 1;
  }
  return delta;
}

function measureIndent(line: string): number {
  let indent = 0;
  while (indent < line.length) {
    const ch = line[indent];
    if (ch === " ") indent += 1;
    else if (ch === "\t") indent += 2;
    else break;
  }
  return indent;
}

function finalizeDraftToNodeView(
  draft: RawProxyDraft,
  index: number
): SubscriptionProxyNodeView | null {
  const typeLower = draft.type.trim().toLowerCase();
  if (typeLower === "direct" || typeLower === "reject") {
    return null;
  }
  const server = stripHostBrackets(draft.server);
  const name = draft.name.trim() || server || `节点 #${index + 1}`;
  if (!name && !server) {
    return null;
  }
  const protocol = normalizeProtocolName(typeLower) || (typeLower ? typeLower.toUpperCase() : "PROXY");
  const port = draft.port;
  const target = server && port !== null ? formatHostPort(server, port) : server || null;
  const udpOnly = UDP_ONLY_PROTOCOLS.has(typeLower) || draft.network === "udp";

  let probeable = true;
  let skipReason: string | null = null;
  if (udpOnly) {
    probeable = false;
    skipReason = "UDP 协议暂不支持控制面 TCP 测速";
  } else if (!server || port === null) {
    probeable = false;
    skipReason = "未配置有效的服务器地址或端口";
  } else if (!isPublicProbeHost(server)) {
    probeable = false;
    skipReason = "非公网目标地址，出于安全限制已跳过";
  } else if (!isAllowedProbePort(port)) {
    probeable = false;
    skipReason = "目标端口不允许探测";
  }

  return {
    index,
    name,
    type: typeLower || "unknown",
    protocol,
    server,
    port,
    target,
    udpOnly,
    probeable,
    skipReason,
  };
}

/**
 * Extracts sanitized proxy node metadata from top-level `proxies:` in Clash/Mihomo YAML.
 * Supports both block-style and single/multi-line flow-style entries. Never exposes secrets.
 */
export function extractSubscriptionProxies(
  rawYaml: string
): SubscriptionProxyNodeView[] {
  if (typeof rawYaml !== "string" || rawYaml.trim() === "") {
    return [];
  }

  const normalized = stripBom(rawYaml).replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const lines = normalized.split("\n");

  const drafts: RawProxyDraft[] = [];
  let inProxiesSection = false;
  let itemIndent: number | null = null;
  let currentBlock: RawProxyDraft | null = null;
  let currentBlockFieldIndent: number | null = null;
  let flowBuffer: string | null = null;
  let flowBraceDepth = 0;

  const pushDraft = (draft: RawProxyDraft | null): void => {
    if (!draft) return;
    if (drafts.length >= MAX_SUBSCRIPTION_PROXIES_LIST) return;
    if (draft.name || draft.server || draft.type) {
      drafts.push(draft);
    }
  };

  const flushCurrent = (): void => {
    if (flowBuffer !== null) {
      pushDraft(parseFlowMappingProxy(flowBuffer));
      flowBuffer = null;
      flowBraceDepth = 0;
    }
    if (currentBlock !== null) {
      pushDraft(currentBlock);
      currentBlock = null;
      currentBlockFieldIndent = null;
    }
  };

  for (const rawLine of lines) {
    if (drafts.length >= MAX_SUBSCRIPTION_PROXIES_LIST) {
      break;
    }
    const trimmed = rawLine.trim();
    if (trimmed === "" || trimmed.startsWith("#")) {
      continue;
    }
    if (trimmed === "---" || trimmed === "...") {
      flushCurrent();
      inProxiesSection = false;
      itemIndent = null;
      continue;
    }

    const indent = measureIndent(rawLine);
    const isSeqItem =
      trimmed === "-" ||
      trimmed.startsWith("- ") ||
      trimmed.startsWith("-\t") ||
      /^-\s*[\{\["']/.test(trimmed);

    // Top-level key starts or ends the `proxies:` section.
    if (indent === 0 && !isSeqItem) {
      const colonIdx = rawLine.indexOf(":");
      if (colonIdx > 0) {
        const key = rawLine
          .slice(0, colonIdx)
          .trim()
          .replace(/^["']|["']$/g, "")
          .toLowerCase();
        const rest = stripYamlInlineComment(rawLine.slice(colonIdx + 1)).trim();

        flushCurrent();
        itemIndent = null;

        if (key === "proxies") {
          if (rest.startsWith("[") && rest.endsWith("]")) {
            const inner = rest.slice(1, -1).trim();
            if (inner) {
              for (const flowItem of splitTopLevelFlowItems(inner)) {
                if (drafts.length >= MAX_SUBSCRIPTION_PROXIES_LIST) break;
                pushDraft(parseFlowMappingProxy(flowItem));
              }
            }
            inProxiesSection = false;
          } else {
            inProxiesSection = true;
          }
        } else {
          inProxiesSection = false;
        }
        continue;
      }
    }

    if (!inProxiesSection) {
      continue;
    }

    // Continue accumulating a multi-line flow mapping item (`- { ... \n ... }`).
    if (flowBuffer !== null) {
      flowBuffer += " " + trimmed;
      flowBraceDepth += countFlowBraceDelta(trimmed);
      if (flowBraceDepth <= 0) {
        pushDraft(parseFlowMappingProxy(flowBuffer));
        flowBuffer = null;
        flowBraceDepth = 0;
      }
      continue;
    }

    if (isSeqItem) {
      if (itemIndent === null || indent < itemIndent) {
        itemIndent = indent;
      }
      if (indent === itemIndent) {
        flushCurrent();
        const afterDash = trimmed.slice(1).trim();
        if (afterDash.startsWith("{")) {
          const delta = countFlowBraceDelta(afterDash);
          if (delta <= 0) {
            pushDraft(parseFlowMappingProxy(afterDash));
          } else {
            flowBuffer = afterDash;
            flowBraceDepth = delta;
          }
          continue;
        }

        currentBlock = {
          name: "",
          type: "",
          server: "",
          port: null,
          network: "",
        };
        if (afterDash !== "") {
          const dashOffset = rawLine.indexOf("-");
          const restRaw = rawLine.slice(dashOffset + 1);
          const leadingSpaces = restRaw.length - restRaw.trimStart().length;
          currentBlockFieldIndent = indent + 1 + Math.max(1, leadingSpaces);
          const colonIdx = findFlowColonIndex(afterDash);
          if (colonIdx > 0) {
            const key = unquoteYamlScalar(afterDash.slice(0, colonIdx));
            const val = afterDash.slice(colonIdx + 1).trim();
            if (key) {
              applyProxyField(currentBlock, key, val);
            }
          }
        }
        continue;
      }
    }

    // Nested field inside current block proxy item.
    if (currentBlock !== null) {
      if (currentBlockFieldIndent === null) {
        if (indent > (itemIndent ?? 0)) {
          currentBlockFieldIndent = indent;
        }
      }
      if (currentBlockFieldIndent !== null && indent === currentBlockFieldIndent) {
        const colonIdx = findFlowColonIndex(trimmed);
        if (colonIdx > 0) {
          const key = unquoteYamlScalar(trimmed.slice(0, colonIdx));
          const val = trimmed.slice(colonIdx + 1).trim();
          if (key) {
            applyProxyField(currentBlock, key, val);
          }
        }
      }
    }
  }

  flushCurrent();

  const nodes: SubscriptionProxyNodeView[] = [];
  for (const draft of drafts) {
    const view = finalizeDraftToNodeView(draft, nodes.length);
    if (view) {
      nodes.push(view);
    }
  }
  return nodes;
}

export async function probeSubscriptionProxies(
  proxies: readonly SubscriptionProxyNodeView[],
  indices: readonly number[],
  options: {
    probeTcp?: TcpProbeFn;
    now?: () => Date;
    targetTimeoutMs?: number;
    concurrency?: number;
  } = {}
): Promise<SubscriptionProxyProbeResult[]> {
  const probeTcp = options.probeTcp ?? defaultTcpProbe;
  const nowFn = options.now ?? (() => new Date());
  const targetTimeoutMs =
    options.targetTimeoutMs ?? SUBSCRIPTION_PROBE_TARGET_TIMEOUT_MS;
  const concurrency = Math.max(
    1,
    Math.min(
      SUBSCRIPTION_PROBE_CONCURRENCY,
      options.concurrency ?? SUBSCRIPTION_PROBE_CONCURRENCY
    )
  );

  const selected: SubscriptionProxyNodeView[] = [];
  const seenIdx = new Set<number>();
  for (const rawIdx of indices) {
    if (!Number.isInteger(rawIdx) || rawIdx < 0 || rawIdx >= proxies.length) {
      continue;
    }
    if (seenIdx.has(rawIdx)) continue;
    seenIdx.add(rawIdx);
    const item = proxies[rawIdx];
    if (item) {
      selected.push(item);
    }
    if (selected.length >= MAX_SUBSCRIPTION_PROBE_BATCH) {
      break;
    }
  }

  // Deduplicate identical host:port probes within the same batch.
  interface UniqueTargetWork {
    key: string;
    server: string;
    port: number;
  }
  const uniqueWork: UniqueTargetWork[] = [];
  const seenTarget = new Set<string>();
  for (const item of selected) {
    if (!item.probeable || !item.server || item.port === null) continue;
    const key = `${item.server.toLowerCase()}:${item.port}`;
    if (seenTarget.has(key)) continue;
    seenTarget.add(key);
    uniqueWork.push({ key, server: item.server, port: item.port });
  }

  const probeOutcomeByKey = new Map<
    string,
    { res: TcpProbeResult; probedAt: string }
  >();
  let cursor = 0;

  const runWorker = async (): Promise<void> => {
    while (cursor < uniqueWork.length) {
      const work = uniqueWork[cursor++];
      if (!work) continue;
      let res: TcpProbeResult;
      try {
        res = await probeTcp(work.server, work.port, targetTimeoutMs);
      } catch (err) {
        res = {
          ok: false,
          latencyMs: null,
          error: summarizeProbeError(err),
        };
      }
      probeOutcomeByKey.set(work.key, {
        res,
        probedAt: formatRFC3339(nowFn()),
      });
    }
  };

  if (uniqueWork.length > 0) {
    const workerCount = Math.min(concurrency, uniqueWork.length);
    await Promise.all(Array.from({ length: workerCount }, () => runWorker()));
  }

  const fallbackNow = formatRFC3339(nowFn());
  return selected.map((item): SubscriptionProxyProbeResult => {
    if (!item.probeable || !item.server || item.port === null) {
      return {
        index: item.index,
        name: item.name,
        ok: false,
        skipped: true,
        latencyMs: null,
        target: item.target,
        protocol: item.protocol,
        method: "tcp",
        error: item.skipReason ?? "该节点不支持 TCP 延迟探测",
        probedAt: fallbackNow,
      };
    }

    const key = `${item.server.toLowerCase()}:${item.port}`;
    const entry = probeOutcomeByKey.get(key);
    const res = entry?.res;
    const probedAt = entry?.probedAt ?? fallbackNow;

    if (res?.ok && res.latencyMs !== null && Number.isFinite(res.latencyMs)) {
      const clampedMs = Math.max(1, Math.min(60000, Math.round(res.latencyMs)));
      return {
        index: item.index,
        name: item.name,
        ok: true,
        skipped: false,
        latencyMs: clampedMs,
        target: item.target,
        protocol: item.protocol,
        method: "tcp",
        error: null,
        probedAt,
      };
    }

    return {
      index: item.index,
      name: item.name,
      ok: false,
      skipped: false,
      latencyMs: -1,
      target: item.target,
      protocol: item.protocol,
      method: "tcp",
      error: res?.error ?? "连接超时",
      probedAt,
    };
  });
}
