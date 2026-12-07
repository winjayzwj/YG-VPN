import type { Context } from "hono";
import { randomHex } from "../crypto.js";
import {
  CACHE_NS_BOOTSTRAP,
  CACHE_NS_CLIENT_SYNC,
  SUBSCRIPTION_FULL_COLS,
  SUBSCRIPTION_META_COLS,
  bumpUsersSyncVersion,
  listSubscriptionAssignedUserIds,
  listUserSubscriptionIds,
  pgCacheInvalidateNamespaces,
  subscriptionToAdminDetailView,
  subscriptionToAdminView,
  verifyUsersExist,
  writeAuditLog,
} from "../db.js";
import {
  MAX_SUBSCRIPTION_JSON_BODY_BYTES,
  getBooleanField,
  getStringArrayField,
  getStringField,
  jsonError,
  jsonOk,
  readJsonObject,
  readResponseTextLimited,
} from "../http.js";
import {
  validatePublicHttpUrl,
  type PublicHttpUrlValidationResult,
} from "../net-guard.js";
import {
  MAX_SUBSCRIPTION_PROBE_BATCH,
  extractSubscriptionProxies,
  probeSubscriptionProxies,
} from "../node-probe.js";
import type {
  AdminSubscriptionDetailView,
  AdminSubscriptionView,
  SubscriptionRow,
  SubscriptionSourceType,
  SubscriptionStatus,
  WorkerEnv,
} from "../types.js";
import {
  dedupeStrings,
  formatRFC3339,
  isValidUUID,
  stripBom,
} from "../validation.js";
import { authenticateAdmin, type RuntimeServices } from "./auth-client.js";

export const MAX_SUBSCRIPTION_YAML_BYTES = 4 * 1024 * 1024; // 4 MiB
export const SUBSCRIPTION_FETCH_TIMEOUT_MS = 15_000;
const MAX_REDIRECT_HOPS = 5;
const SUBSCRIPTION_ID_RE = /^[a-zA-Z0-9._-]{1,64}$/;

export function validateSubscriptionId(id: string): string | null {
  if (
    !SUBSCRIPTION_ID_RE.test(id) ||
    id === "." ||
    id === ".." ||
    id.includes("..")
  ) {
    return "订阅 ID 须为 1–64 位字母、数字、点、下划线或连字符，且不能包含 ..";
  }
  return null;
}

export async function sha256Hex(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) =>
    b.toString(16).padStart(2, "0")
  ).join("");
}

type SubscriptionMetaRow = Omit<SubscriptionRow, "raw_yaml">;

function stripInlineYamlComment(raw: string): string {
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

function countFlowArrayItems(rawInner: string): number {
  const inner = rawInner.trim();
  if (inner === "") {
    return 0;
  }
  let count = 0;
  let hasTokenInCurrentItem = false;
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]!;
    if (escaped) {
      escaped = false;
      hasTokenInCurrentItem = true;
      continue;
    }
    if (ch === "\\" && inDouble) {
      escaped = true;
      hasTokenInCurrentItem = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      if (inSingle && inner[i + 1] === "'") {
        i += 1;
        hasTokenInCurrentItem = true;
        continue;
      }
      inSingle = !inSingle;
      hasTokenInCurrentItem = true;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      hasTokenInCurrentItem = true;
      continue;
    }
    if (inSingle || inDouble) {
      hasTokenInCurrentItem = true;
      continue;
    }
    if (ch === "{" || ch === "[") {
      depth += 1;
      hasTokenInCurrentItem = true;
    } else if (ch === "}" || ch === "]") {
      depth = Math.max(0, depth - 1);
      hasTokenInCurrentItem = true;
    } else if (ch === "," && depth === 0) {
      if (hasTokenInCurrentItem) {
        count += 1;
        hasTokenInCurrentItem = false;
      }
    } else if (!/\s/.test(ch)) {
      hasTokenInCurrentItem = true;
    }
  }
  if (hasTokenInCurrentItem) {
    count += 1;
  }
  return count;
}

export type ClashYamlParseResult =
  | {
      ok: true;
      normalizedYaml: string;
      proxyCount: number;
      groupCount: number;
      ruleCount: number;
    }
  | { ok: false; error: string };

/**
 * Lightweight zero-dependency Clash/Mihomo YAML validator and entry counter.
 * Counts top-level `proxies:`, `proxy-groups:`, and `rules:` list entries
 * without miscounting nested `proxies:` lists inside `proxy-groups:`.
 */
export function parseClashSubscriptionYaml(raw: string): ClashYamlParseResult {
  if (typeof raw !== "string") {
    return { ok: false, error: "请提供 Clash YAML 订阅内容" };
  }
  if (raw.includes("\0")) {
    return { ok: false, error: "YAML 内容不能包含空字节" };
  }
  const normalizedYaml = stripBom(raw);
  const byteLength = new TextEncoder().encode(normalizedYaml).byteLength;
  if (byteLength === 0 || normalizedYaml.trim() === "") {
    return { ok: false, error: "Clash YAML 内容不能为空" };
  }
  if (byteLength > MAX_SUBSCRIPTION_YAML_BYTES) {
    return { ok: false, error: "Clash YAML 文件过大（上限 4 MB）" };
  }

  type Section = "proxies" | "proxy-groups" | "rules" | null;
  let section: Section = null;
  let itemIndent: number | null = null;
  let proxyCount = 0;
  let groupCount = 0;
  let ruleCount = 0;
  let hasProviders = false;

  const lines = normalizedYaml.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (trimmed === "" || trimmed.startsWith("#")) {
      continue;
    }
    if (trimmed === "---" || trimmed === "...") {
      section = null;
      itemIndent = null;
      continue;
    }

    let indent = 0;
    while (indent < rawLine.length) {
      const ch = rawLine[indent];
      if (ch === " ") {
        indent += 1;
      } else if (ch === "\t") {
        indent += 2;
      } else {
        break;
      }
    }

    const isSeqItem =
      trimmed === "-" ||
      trimmed.startsWith("- ") ||
      trimmed.startsWith("-\t") ||
      /^-\s*[\{\["']/.test(trimmed);

    // Top-level mapping key (indent === 0 and not a sequence item)
    if (indent === 0 && !isSeqItem) {
      const colonIdx = rawLine.indexOf(":");
      if (colonIdx > 0) {
        const key = rawLine
          .slice(0, colonIdx)
          .trim()
          .replace(/^["']|["']$/g, "")
          .toLowerCase();
        const rest = stripInlineYamlComment(rawLine.slice(colonIdx + 1)).trim();

        itemIndent = null;
        if (key === "proxies") {
          section = "proxies";
          if (rest.startsWith("[") && rest.endsWith("]")) {
            proxyCount += countFlowArrayItems(rest.slice(1, -1));
            section = null;
          }
        } else if (key === "proxy-groups") {
          section = "proxy-groups";
          if (rest.startsWith("[") && rest.endsWith("]")) {
            groupCount += countFlowArrayItems(rest.slice(1, -1));
            section = null;
          }
        } else if (key === "rules") {
          section = "rules";
          if (rest.startsWith("[") && rest.endsWith("]")) {
            ruleCount += countFlowArrayItems(rest.slice(1, -1));
            section = null;
          }
        } else {
          if (
            (key === "proxy-providers" || key === "rule-providers") &&
            rest !== "{}" &&
            rest !== "[]" &&
            rest !== "null" &&
            rest !== "~"
          ) {
            hasProviders = true;
          }
          section = null;
        }
        continue;
      }
    }

    if (section !== null && isSeqItem) {
      if (itemIndent === null || indent < itemIndent) {
        itemIndent = indent;
      }
      if (indent === itemIndent) {
        if (section === "proxies") {
          proxyCount += 1;
        } else if (section === "proxy-groups") {
          groupCount += 1;
        } else if (section === "rules") {
          ruleCount += 1;
        }
      }
    }
  }

  if (!hasProviders && proxyCount + groupCount + ruleCount === 0) {
    return {
      ok: false,
      error: "无效的 Clash YAML：未检测到有效的 proxies、proxy-groups、rules 或 providers 配置",
    };
  }

  return {
    ok: true,
    normalizedYaml,
    proxyCount,
    groupCount,
    ruleCount,
  };
}

export interface ParsedSubscriptionUserinfo {
  uploadBytes: number;
  downloadBytes: number;
  totalBytes: number;
  expireAt: string | null;
}

export function parseSubscriptionUserinfo(
  headerValue: string | null | undefined
): ParsedSubscriptionUserinfo {
  const result: ParsedSubscriptionUserinfo = {
    uploadBytes: 0,
    downloadBytes: 0,
    totalBytes: 0,
    expireAt: null,
  };
  if (!headerValue || typeof headerValue !== "string") {
    return result;
  }
  const parts = headerValue.split(/[;,\s]+/);
  for (const part of parts) {
    const eqIdx = part.indexOf("=");
    if (eqIdx <= 0) {
      continue;
    }
    const key = part.slice(0, eqIdx).trim().toLowerCase();
    const rawVal = part.slice(eqIdx + 1).trim();
    const num = Number(rawVal);
    if (!Number.isFinite(num) || num < 0) {
      continue;
    }
    if (key === "upload") {
      result.uploadBytes = Math.min(Number.MAX_SAFE_INTEGER, Math.floor(num));
    } else if (key === "download") {
      result.downloadBytes = Math.min(Number.MAX_SAFE_INTEGER, Math.floor(num));
    } else if (key === "total") {
      result.totalBytes = Math.min(Number.MAX_SAFE_INTEGER, Math.floor(num));
    } else if (key === "expire" && num > 0) {
      const ms = num > 1_000_000_000_000 ? Math.floor(num) : Math.floor(num) * 1000;
      const d = new Date(ms);
      if (!Number.isNaN(d.getTime())) {
        result.expireAt = d.toISOString();
      }
    }
  }
  return result;
}

export type UrlValidationResult = PublicHttpUrlValidationResult;

/**
 * Validates a remote subscription URL against SSRF targets via shared net-guard.
 */
export function validateSubscriptionUrl(rawUrl: string): UrlValidationResult {
  return validatePublicHttpUrl(rawUrl);
}

export type RemoteSubscriptionFetchResult =
  | {
      ok: true;
      rawYaml: string;
      contentHash: string;
      proxyCount: number;
      groupCount: number;
      ruleCount: number;
      uploadBytes: number;
      downloadBytes: number;
      totalBytes: number;
      expireAt: string | null;
    }
  | { ok: false; status: 400 | 502; error: string };

export async function fetchRemoteSubscription(
  rawUrl: string,
  fetchFn: typeof fetch
): Promise<RemoteSubscriptionFetchResult> {
  const initialCheck = validateSubscriptionUrl(rawUrl);
  if (!initialCheck.ok) {
    return { ok: false, status: 400, error: initialCheck.error };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), SUBSCRIPTION_FETCH_TIMEOUT_MS);

  try {
    let currentUrl = initialCheck.url;
    let res: Response | null = null;
    let capturedUserinfoHeader: string | null = null;

    for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
      try {
        res = await fetchFn(currentUrl.toString(), {
          method: "GET",
          redirect: "manual",
          signal: controller.signal,
          headers: {
            "User-Agent": "clash-meta/1.19 (YG-VPN)",
            Accept: "text/yaml, application/x-yaml, text/plain, */*",
          },
        });
      } catch (err) {
        if (controller.signal.aborted) {
          return { ok: false, status: 502, error: "拉取远程订阅超时（15 秒）" };
        }
        const msg = err instanceof Error ? err.message : "";
        return {
          ok: false,
          status: 502,
          error: msg ? `拉取远程订阅失败：${msg}` : "拉取远程订阅失败",
        };
      }

      const hopUserinfo = res.headers.get("subscription-userinfo")?.trim();
      if (hopUserinfo) {
        capturedUserinfoHeader = hopUserinfo;
      }

      if (res.status >= 300 && res.status < 400) {
        const location = res.headers.get("location");
        await res.body?.cancel().catch(() => {});
        if (!location) {
          return { ok: false, status: 502, error: "远程订阅返回无效重定向" };
        }
        if (hop === MAX_REDIRECT_HOPS) {
          return { ok: false, status: 502, error: "远程订阅重定向次数过多" };
        }
        let nextResolved: URL;
        try {
          nextResolved = new URL(location, currentUrl);
        } catch {
          return { ok: false, status: 502, error: "远程订阅重定向地址无效" };
        }
        const hopCheck = validateSubscriptionUrl(nextResolved.toString());
        if (!hopCheck.ok) {
          return { ok: false, status: 400, error: hopCheck.error };
        }
        currentUrl = hopCheck.url;
        continue;
      }

      break;
    }

    if (!res) {
      return { ok: false, status: 502, error: "拉取远程订阅失败" };
    }
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      return {
        ok: false,
        status: 502,
        error: `远程订阅返回 HTTP ${res.status}`,
      };
    }

    const bodyRes = await readResponseTextLimited(
      res,
      MAX_SUBSCRIPTION_YAML_BYTES,
      {
        tooLarge: "远程订阅响应过大（上限 4 MB）",
        ioError: "读取远程订阅响应失败",
      }
    );
    if (!bodyRes.ok) {
      if (bodyRes.kind === "io_error") {
        return {
          ok: false,
          status: 502,
          error: controller.signal.aborted
            ? "拉取远程订阅超时（15 秒）"
            : bodyRes.error,
        };
      }
      return { ok: false, status: 400, error: bodyRes.error };
    }

    const parsedYaml = parseClashSubscriptionYaml(bodyRes.text);
    if (!parsedYaml.ok) {
      return { ok: false, status: 400, error: parsedYaml.error };
    }

    const finalUserinfoHeader =
      res.headers.get("subscription-userinfo")?.trim() || capturedUserinfoHeader;
    const userinfo = parseSubscriptionUserinfo(finalUserinfoHeader);
    const contentHash = await sha256Hex(parsedYaml.normalizedYaml);

    return {
      ok: true,
      rawYaml: parsedYaml.normalizedYaml,
      contentHash,
      proxyCount: parsedYaml.proxyCount,
      groupCount: parsedYaml.groupCount,
      ruleCount: parsedYaml.ruleCount,
      uploadBytes: userinfo.uploadBytes,
      downloadBytes: userinfo.downloadBytes,
      totalBytes: userinfo.totalBytes,
      expireAt: userinfo.expireAt,
    };
  } finally {
    clearTimeout(timer);
  }
}

function parseSourceType(raw: string | undefined): SubscriptionSourceType | null {
  if (raw === undefined || raw.trim() === "") {
    return "upload";
  }
  const v = raw.trim().toLowerCase();
  if (v === "upload" || v === "paste" || v === "url") {
    return v;
  }
  return null;
}

function validateUserUuidList(ids: readonly string[]): string | null {
  for (const id of ids) {
    if (!isValidUUID(id)) {
      return `无效的用户 ID "${id}"`;
    }
  }
  return null;
}

// GET /api/v1/admin/subscriptions
export async function handleAdminListSubscriptions(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const db = services.getDb();
  try {
    const [subRes, bindRes] = await Promise.all([
      db.query<Omit<SubscriptionRow, "raw_yaml">>(
        `SELECT ${SUBSCRIPTION_META_COLS} FROM subscriptions ORDER BY created_at DESC, name ASC`
      ),
      db.query<{ user_id: string; subscription_id: string }>(
        `SELECT user_id, subscription_id FROM user_subscriptions ORDER BY assigned_at ASC`
      ),
    ]);

    const usersBySub = new Map<string, string[]>();
    for (const row of bindRes.rows) {
      const list = usersBySub.get(row.subscription_id) ?? [];
      list.push(row.user_id);
      usersBySub.set(row.subscription_id, list);
    }

    const subscriptions: AdminSubscriptionView[] = subRes.rows.map((s) =>
      subscriptionToAdminView(s, usersBySub.get(s.id) ?? [])
    );

    return jsonOk(c, { subscriptions }, 200);
  } catch {
    return jsonError(c, 500, "internal_error", "查询订阅列表失败");
  }
}

// GET /api/v1/admin/subscriptions/:id
export async function handleAdminGetSubscription(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const subId = (c.req.param("id") ?? "").trim();
  const idErr = validateSubscriptionId(subId);
  if (idErr) {
    return jsonError(c, 400, "bad_request", idErr);
  }

  const db = services.getDb();
  try {
    const [subRes, assignedUserIds] = await Promise.all([
      db.query<SubscriptionRow>(
        `SELECT ${SUBSCRIPTION_FULL_COLS} FROM subscriptions WHERE id = $1`,
        [subId]
      ),
      listSubscriptionAssignedUserIds(db, subId),
    ]);
    const row = subRes.rows[0];
    if (!row) {
      return jsonError(c, 404, "not_found", "订阅不存在");
    }

    const subscription: AdminSubscriptionDetailView =
      subscriptionToAdminDetailView(row, assignedUserIds);
    return jsonOk(c, { subscription }, 200);
  } catch {
    return jsonError(c, 500, "internal_error", "查询订阅详情失败");
  }
}

// GET /api/v1/admin/subscriptions/:id/nodes
export async function handleAdminListSubscriptionNodes(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const subId = (c.req.param("id") ?? "").trim();
  const idErr = validateSubscriptionId(subId);
  if (idErr) {
    return jsonError(c, 400, "bad_request", idErr);
  }

  const db = services.getDb();
  let row: SubscriptionRow | undefined;
  try {
    const res = await db.query<SubscriptionRow>(
      `SELECT ${SUBSCRIPTION_FULL_COLS} FROM subscriptions WHERE id = $1`,
      [subId]
    );
    row = res.rows[0];
  } catch {
    return jsonError(c, 500, "internal_error", "读取订阅节点失败");
  }
  if (!row) {
    return jsonError(c, 404, "not_found", "订阅不存在");
  }

  const nodes = extractSubscriptionProxies(row.raw_yaml);
  const probeableCount = nodes.filter((n) => n.probeable).length;
  const udpOnlyCount = nodes.filter((n) => n.udpOnly).length;

  return jsonOk(
    c,
    {
      subscription: {
        id: row.id,
        name: row.name,
        sourceType: row.source_type,
        status: row.status,
        proxyCount: Number(row.proxy_count ?? 0),
        groupCount: Number(row.group_count ?? 0),
        ruleCount: Number(row.rule_count ?? 0),
        updatedAt: formatRFC3339(row.updated_at),
      },
      nodes,
      totalParsed: nodes.length,
      probeableCount,
      udpOnlyCount,
      maxBatchSize: MAX_SUBSCRIPTION_PROBE_BATCH,
    },
    200
  );
}

// POST /api/v1/admin/subscriptions/:id/probe
export async function handleAdminProbeSubscriptionNodes(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const subId = (c.req.param("id") ?? "").trim();
  const idErr = validateSubscriptionId(subId);
  if (idErr) {
    return jsonError(c, 400, "bad_request", idErr);
  }

  const parsedBody = await readJsonObject(c, true);
  if (!parsedBody.ok) {
    return jsonError(c, 400, "bad_request", parsedBody.error);
  }
  const req = parsedBody.data;

  let requestedIndices: number[] | undefined;
  if (req["indices"] !== undefined) {
    if (!Array.isArray(req["indices"])) {
      return jsonError(c, 400, "bad_request", "indices 须为非负整数数组");
    }
    const cleanIndices: number[] = [];
    const seen = new Set<number>();
    for (const item of req["indices"]) {
      if (
        typeof item !== "number" ||
        !Number.isInteger(item) ||
        item < 0
      ) {
        return jsonError(c, 400, "bad_request", "indices 中的节点索引须为非负整数");
      }
      if (!seen.has(item)) {
        seen.add(item);
        cleanIndices.push(item);
      }
    }
    if (cleanIndices.length === 0) {
      return jsonError(c, 400, "bad_request", "请至少指定一个待探测的节点索引");
    }
    if (cleanIndices.length > MAX_SUBSCRIPTION_PROBE_BATCH) {
      return jsonError(
        c,
        400,
        "bad_request",
        `单次最多探测 ${MAX_SUBSCRIPTION_PROBE_BATCH} 个节点`
      );
    }
    requestedIndices = cleanIndices;
  }

  const db = services.getDb();
  let row: SubscriptionRow | undefined;
  try {
    const res = await db.query<SubscriptionRow>(
      `SELECT ${SUBSCRIPTION_FULL_COLS} FROM subscriptions WHERE id = $1`,
      [subId]
    );
    row = res.rows[0];
  } catch {
    return jsonError(c, 500, "internal_error", "读取订阅节点失败");
  }
  if (!row) {
    return jsonError(c, 404, "not_found", "订阅不存在");
  }

  const nodes = extractSubscriptionProxies(row.raw_yaml);
  const indicesToProbe =
    requestedIndices !== undefined
      ? requestedIndices
      : nodes
          .filter((n) => n.probeable)
          .slice(0, MAX_SUBSCRIPTION_PROBE_BATCH)
          .map((n) => n.index);

  if (requestedIndices !== undefined) {
    for (const idx of requestedIndices) {
      if (idx >= nodes.length) {
        return jsonError(c, 400, "bad_request", `节点索引 ${idx} 超出订阅节点范围`);
      }
    }
  }

  const results = await probeSubscriptionProxies(nodes, indicesToProbe, {
    probeTcp: services.probeTcp,
    now: services.now,
  });

  return jsonOk(
    c,
    {
      subscriptionId: row.id,
      results,
      probedAt: formatRFC3339(services.now()),
    },
    200
  );
}

// POST /api/v1/admin/subscriptions
export async function handleAdminCreateSubscription(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const parsed = await readJsonObject(c, false, MAX_SUBSCRIPTION_JSON_BODY_BYTES);
  if (!parsed.ok) {
    return jsonError(c, 400, "bad_request", parsed.error);
  }
  const req = parsed.data;

  const name = (getStringField(req, "name") ?? "").trim();
  if (!name || name.length > 120) {
    return jsonError(c, 400, "bad_request", "请填写 1–120 字符以内的订阅名称");
  }

  const sourceType = parseSourceType(getStringField(req, "sourceType"));
  if (!sourceType) {
    return jsonError(
      c,
      400,
      "bad_request",
      "订阅来源类型仅支持 upload、paste 或 url"
    );
  }

  const reqStatus = (getStringField(req, "status") ?? "active").trim();
  if (reqStatus !== "active" && reqStatus !== "disabled") {
    return jsonError(c, 400, "bad_request", "订阅状态仅支持 active 或 disabled");
  }
  const status: SubscriptionStatus = reqStatus;
  const isDefault = getBooleanField(req, "isDefault") ?? false;

  const assignedUserIds = dedupeStrings(
    getStringArrayField(req, "assignedUserIds")
  );
  const uuidErr = validateUserUuidList(assignedUserIds);
  if (uuidErr) {
    return jsonError(c, 400, "bad_request", uuidErr);
  }

  let sourceUrl: string | null = null;
  let rawYaml = "";
  let proxyCount = 0;
  let groupCount = 0;
  let ruleCount = 0;
  let uploadBytes = 0;
  let downloadBytes = 0;
  let totalBytes = 0;
  let expireAt: string | null = null;
  let lastFetchedAt: string | null = null;
  let contentHash = "";

  if (sourceType === "url") {
    const rawUrl = (getStringField(req, "sourceUrl") ?? "").trim();
    const fetched = await fetchRemoteSubscription(
      rawUrl,
      services.fetchSubscription
    );
    if (!fetched.ok) {
      return jsonError(
        c,
        fetched.status,
        fetched.status === 400 ? "bad_request" : "upstream_error",
        fetched.error
      );
    }
    sourceUrl = rawUrl;
    rawYaml = fetched.rawYaml;
    proxyCount = fetched.proxyCount;
    groupCount = fetched.groupCount;
    ruleCount = fetched.ruleCount;
    uploadBytes = fetched.uploadBytes;
    downloadBytes = fetched.downloadBytes;
    totalBytes = fetched.totalBytes;
    expireAt = fetched.expireAt;
    lastFetchedAt = services.now().toISOString();
    contentHash = fetched.contentHash;
  } else {
    const yamlInput = getStringField(req, "rawYaml") ?? "";
    const parsedYaml = parseClashSubscriptionYaml(yamlInput);
    if (!parsedYaml.ok) {
      return jsonError(c, 400, "bad_request", parsedYaml.error);
    }
    rawYaml = parsedYaml.normalizedYaml;
    proxyCount = parsedYaml.proxyCount;
    groupCount = parsedYaml.groupCount;
    ruleCount = parsedYaml.ruleCount;
    contentHash = await sha256Hex(rawYaml);
  }

  const subId = `sub_${randomHex(8)}`;
  const db = services.getDb();
  const admin = auth.admin;

  type CreateOutcome =
    | { kind: "error"; status: 400 | 409; code: string; message: string }
    | { kind: "ok"; subscription: AdminSubscriptionView };

  let outcome: CreateOutcome;
  try {
    outcome = await db.withTransaction<CreateOutcome>(async (tx) => {
      if (assignedUserIds.length > 0) {
        const missingErr = await verifyUsersExist(tx, assignedUserIds);
        if (missingErr) {
          return {
            kind: "error",
            status: 400,
            code: "bad_request",
            message: missingErr,
          };
        }
      }

      if (sourceType === "url" && sourceUrl) {
        const dupRes = await tx.query<{ id: string; name: string }>(
          `SELECT id, name FROM subscriptions WHERE source_type = 'url' AND source_url = $1 LIMIT 1`,
          [sourceUrl]
        );
        const dup = dupRes.rows[0];
        if (dup) {
          return {
            kind: "error",
            status: 409,
            code: "conflict",
            message: `该远程订阅地址已存在（${dup.name}），请直接编辑或刷新原订阅`,
          };
        }
      } else if (sourceType !== "url") {
        const dupRes = await tx.query<{ id: string; name: string }>(
          `SELECT id, name FROM subscriptions WHERE LOWER(name) = LOWER($1) AND content_hash = $2 LIMIT 1`,
          [name, contentHash]
        );
        const dup = dupRes.rows[0];
        if (dup) {
          return {
            kind: "error",
            status: 409,
            code: "conflict",
            message: `已存在同名且内容相同的订阅（${dup.name}），请直接编辑原订阅`,
          };
        }
      }

      const insRes = await tx.query<SubscriptionMetaRow>(
        `INSERT INTO subscriptions (
           id, name, source_type, source_url, raw_yaml,
           proxy_count, group_count, rule_count,
           upload_bytes, download_bytes, total_bytes, expire_at,
           status, is_default, last_fetched_at, content_hash
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
         RETURNING ${SUBSCRIPTION_META_COLS}`,
        [
          subId,
          name,
          sourceType,
          sourceUrl,
          rawYaml,
          proxyCount,
          groupCount,
          ruleCount,
          uploadBytes,
          downloadBytes,
          totalBytes,
          expireAt,
          status,
          isDefault,
          lastFetchedAt,
          contentHash,
        ]
      );
      const created = insRes.rows[0]!;

      for (const uid of assignedUserIds) {
        await tx.query(
          `INSERT INTO user_subscriptions (user_id, subscription_id)
           VALUES ($1, $2)
           ON CONFLICT (user_id, subscription_id) DO NOTHING`,
          [uid, created.id]
        );
      }

      if (assignedUserIds.length > 0) {
        await bumpUsersSyncVersion(tx, assignedUserIds);
      }

      await writeAuditLog(tx, {
        actorUserId: admin.id,
        actorType: "admin",
        actorName: admin.username,
        action: "admin.subscription_created",
        targetType: "subscription",
        targetId: created.id,
        detail: {
          name: created.name,
          sourceType: created.source_type,
          proxyCount,
          groupCount,
          ruleCount,
          isDefault,
          assignedCount: assignedUserIds.length,
        },
      });

      return {
        kind: "ok",
        subscription: subscriptionToAdminView(created, assignedUserIds),
      };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "创建订阅失败");
  }

  if (outcome.kind === "error") {
    return jsonError(c, outcome.status, outcome.code, outcome.message);
  }

  await pgCacheInvalidateNamespaces(db, [
    CACHE_NS_BOOTSTRAP,
    ...(assignedUserIds.length > 0 ? [CACHE_NS_CLIENT_SYNC] : []),
  ]);

  return jsonOk(c, { subscription: outcome.subscription }, 201);
}

// PATCH /api/v1/admin/subscriptions/:id
export async function handleAdminUpdateSubscription(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const subId = (c.req.param("id") ?? "").trim();
  const idErr = validateSubscriptionId(subId);
  if (idErr) {
    return jsonError(c, 400, "bad_request", idErr);
  }

  const parsed = await readJsonObject(c, false, MAX_SUBSCRIPTION_JSON_BODY_BYTES);
  if (!parsed.ok) {
    return jsonError(c, 400, "bad_request", parsed.error);
  }
  const req = parsed.data;

  const db = services.getDb();
  const admin = auth.admin;

  const reqNameRaw = getStringField(req, "name");
  let reqName: string | undefined;
  if (reqNameRaw !== undefined) {
    const v = reqNameRaw.trim();
    if (!v || v.length > 120) {
      return jsonError(c, 400, "bad_request", "请填写 1–120 字符以内的订阅名称");
    }
    reqName = v;
  }

  const reqStatusRaw = getStringField(req, "status");
  let reqStatus: SubscriptionStatus | undefined;
  if (reqStatusRaw !== undefined) {
    const v = reqStatusRaw.trim();
    if (v !== "active" && v !== "disabled") {
      return jsonError(c, 400, "bad_request", "订阅状态仅支持 active 或 disabled");
    }
    reqStatus = v;
  }

  const reqIsDefault = getBooleanField(req, "isDefault");

  let reqSourceType: SubscriptionSourceType | undefined;
  if (req["sourceType"] !== undefined) {
    const st = parseSourceType(getStringField(req, "sourceType"));
    if (!st) {
      return jsonError(
        c,
        400,
        "bad_request",
        "订阅来源类型仅支持 upload、paste 或 url"
      );
    }
    reqSourceType = st;
  }

  const reqSourceUrl =
    typeof req["sourceUrl"] === "string" ? req["sourceUrl"].trim() : undefined;
  const rawYamlInput =
    typeof req["rawYaml"] === "string" && req["rawYaml"].trim() !== ""
      ? req["rawYaml"]
      : undefined;

  const reqAssignedUserIds = getStringArrayField(req, "assignedUserIds");
  let nextAssignedUserIds: string[] | undefined;
  if (reqAssignedUserIds !== undefined) {
    nextAssignedUserIds = dedupeStrings(reqAssignedUserIds);
    const uuidErr = validateUserUuidList(nextAssignedUserIds);
    if (uuidErr) {
      return jsonError(c, 400, "bad_request", uuidErr);
    }
  }

  // Only load raw_yaml when the caller actually sent rawYaml (needed to check whether content changed).
  // Otherwise load lightweight metadata only, avoiding multi-megabyte I/O on metadata/URL edits.
  let existingMeta: SubscriptionMetaRow | undefined;
  let existingRawYaml: string | undefined;
  try {
    if (rawYamlInput !== undefined) {
      const curRes = await db.query<SubscriptionRow>(
        `SELECT ${SUBSCRIPTION_FULL_COLS} FROM subscriptions WHERE id = $1`,
        [subId]
      );
      const row = curRes.rows[0];
      if (row) {
        existingMeta = row;
        existingRawYaml = row.raw_yaml;
      }
    } else {
      const curRes = await db.query<SubscriptionMetaRow>(
        `SELECT ${SUBSCRIPTION_META_COLS} FROM subscriptions WHERE id = $1`,
        [subId]
      );
      existingMeta = curRes.rows[0];
    }
  } catch {
    return jsonError(c, 500, "internal_error", "读取订阅失败");
  }
  if (!existingMeta) {
    return jsonError(c, 404, "not_found", "订阅不存在");
  }

  interface YamlUpdatePayload {
    rawYaml: string;
    proxyCount: number;
    groupCount: number;
    ruleCount: number;
    contentHash: string;
  }

  interface FetchedUpdatePayload extends YamlUpdatePayload {
    fetchedUrl: string;
    uploadBytes: number;
    downloadBytes: number;
    totalBytes: number;
    expireAt: string | null;
    lastFetchedAt: string;
  }

  let manualYamlUpdate: YamlUpdatePayload | null = null;
  if (rawYamlInput !== undefined) {
    const parsedYaml = parseClashSubscriptionYaml(rawYamlInput);
    if (!parsedYaml.ok) {
      return jsonError(c, 400, "bad_request", parsedYaml.error);
    }
    if (parsedYaml.normalizedYaml !== existingRawYaml) {
      manualYamlUpdate = {
        rawYaml: parsedYaml.normalizedYaml,
        proxyCount: parsedYaml.proxyCount,
        groupCount: parsedYaml.groupCount,
        ruleCount: parsedYaml.ruleCount,
        contentHash: await sha256Hex(parsedYaml.normalizedYaml),
      };
    }
  }

  const plannedSourceType: SubscriptionSourceType =
    reqSourceType ?? existingMeta.source_type;
  let fetchedUpdate: FetchedUpdatePayload | null = null;

  if (plannedSourceType === "url") {
    const targetUrl =
      reqSourceUrl !== undefined ? reqSourceUrl : (existingMeta.source_url ?? "");
    const urlCheck = validateSubscriptionUrl(targetUrl);
    if (!urlCheck.ok) {
      return jsonError(c, 400, "bad_request", urlCheck.error);
    }
    const urlChanged = targetUrl !== (existingMeta.source_url ?? "");
    if (!manualYamlUpdate && (urlChanged || existingMeta.source_type !== "url")) {
      const fetched = await fetchRemoteSubscription(
        targetUrl,
        services.fetchSubscription
      );
      if (!fetched.ok) {
        return jsonError(
          c,
          fetched.status,
          fetched.status === 400 ? "bad_request" : "upstream_error",
          fetched.error
        );
      }
      fetchedUpdate = {
        fetchedUrl: targetUrl,
        rawYaml: fetched.rawYaml,
        proxyCount: fetched.proxyCount,
        groupCount: fetched.groupCount,
        ruleCount: fetched.ruleCount,
        contentHash: fetched.contentHash,
        uploadBytes: fetched.uploadBytes,
        downloadBytes: fetched.downloadBytes,
        totalBytes: fetched.totalBytes,
        expireAt: fetched.expireAt,
        lastFetchedAt: services.now().toISOString(),
      };
    }
  }

  type UpdateOutcome =
    | { kind: "error"; status: 400 | 404 | 409; code: string; message: string }
    | {
        kind: "ok";
        subscription: AdminSubscriptionView;
        affectedUsers: number;
      };

  let outcome: UpdateOutcome;
  try {
    outcome = await db.withTransaction<UpdateOutcome>(async (tx) => {
      const lockRes = await tx.query<SubscriptionMetaRow>(
        `SELECT ${SUBSCRIPTION_META_COLS} FROM subscriptions WHERE id = $1 FOR UPDATE`,
        [subId]
      );
      const latest = lockRes.rows[0];
      if (!latest) {
        return {
          kind: "error",
          status: 404,
          code: "not_found",
          message: "订阅不存在",
        };
      }

      const changedFields: string[] = [];
      let clientVisibleChanged = false;

      let finalName = latest.name;
      if (reqName !== undefined && reqName !== finalName) {
        finalName = reqName;
        changedFields.push("name");
        clientVisibleChanged = true;
      }

      let finalStatus: SubscriptionStatus =
        latest.status === "disabled" ? "disabled" : "active";
      if (reqStatus !== undefined && reqStatus !== finalStatus) {
        finalStatus = reqStatus;
        changedFields.push("status");
        clientVisibleChanged = true;
      }

      let finalIsDefault = Boolean(latest.is_default);
      if (reqIsDefault !== undefined && reqIsDefault !== finalIsDefault) {
        finalIsDefault = reqIsDefault;
        changedFields.push("isDefault");
      }

      let finalSourceType: SubscriptionSourceType = latest.source_type;
      if (reqSourceType !== undefined && reqSourceType !== finalSourceType) {
        finalSourceType = reqSourceType;
        changedFields.push("sourceType");
      }

      let finalSourceUrl: string | null = latest.source_url ?? null;
      let finalUploadBytes = Math.max(0, Math.floor(Number(latest.upload_bytes ?? 0)));
      let finalDownloadBytes = Math.max(
        0,
        Math.floor(Number(latest.download_bytes ?? 0))
      );
      let finalTotalBytes = Math.max(0, Math.floor(Number(latest.total_bytes ?? 0)));
      let finalExpireAt: string | null = latest.expire_at
        ? new Date(latest.expire_at).toISOString()
        : null;
      let finalLastFetchedAt: string | null = latest.last_fetched_at
        ? new Date(latest.last_fetched_at).toISOString()
        : null;

      let yamlUpdate: YamlUpdatePayload | null = null;

      if (finalSourceType === "url") {
        const targetUrl =
          reqSourceUrl !== undefined ? reqSourceUrl : (latest.source_url ?? "");
        const urlCheck = validateSubscriptionUrl(targetUrl);
        if (!urlCheck.ok) {
          return {
            kind: "error",
            status: 400,
            code: "bad_request",
            message: urlCheck.error,
          };
        }
        const urlChanged = targetUrl !== (latest.source_url ?? "");
        if (urlChanged) {
          changedFields.push("sourceUrl");
        }
        finalSourceUrl = targetUrl;

        if (urlChanged || latest.source_type !== "url") {
          const dupRes = await tx.query<{ id: string; name: string }>(
            `SELECT id, name FROM subscriptions WHERE source_type = 'url' AND source_url = $2 AND id <> $1 LIMIT 1`,
            [subId, finalSourceUrl]
          );
          const dup = dupRes.rows[0];
          if (dup) {
            return {
              kind: "error",
              status: 409,
              code: "conflict",
              message: `该远程订阅地址已被其他订阅使用（${dup.name}）`,
            };
          }
        }

        if (manualYamlUpdate) {
          yamlUpdate = manualYamlUpdate;
          changedFields.push("rawYaml");
          clientVisibleChanged = true;
        } else if (fetchedUpdate) {
          if (fetchedUpdate.fetchedUrl !== targetUrl) {
            return {
              kind: "error",
              status: 409,
              code: "conflict",
              message: "订阅远程地址在保存期间被并发修改，请重试",
            };
          }
          yamlUpdate = fetchedUpdate;
          finalUploadBytes = fetchedUpdate.uploadBytes;
          finalDownloadBytes = fetchedUpdate.downloadBytes;
          finalTotalBytes = fetchedUpdate.totalBytes;
          finalExpireAt = fetchedUpdate.expireAt;
          finalLastFetchedAt = fetchedUpdate.lastFetchedAt;
          changedFields.push("rawYaml");
          clientVisibleChanged = true;
        }
      } else {
        finalSourceUrl = null;
        if (latest.source_type === "url") {
          const hadTrafficMeta =
            finalUploadBytes !== 0 ||
            finalDownloadBytes !== 0 ||
            finalTotalBytes !== 0 ||
            finalExpireAt !== null;
          finalUploadBytes = 0;
          finalDownloadBytes = 0;
          finalTotalBytes = 0;
          finalExpireAt = null;
          finalLastFetchedAt = null;
          if (hadTrafficMeta) {
            clientVisibleChanged = true;
          }
        }
        if (manualYamlUpdate) {
          yamlUpdate = manualYamlUpdate;
          changedFields.push("rawYaml");
          clientVisibleChanged = true;
        }
      }

      const prevUserIds = await listSubscriptionAssignedUserIds(tx, subId);
      let finalUserIds = prevUserIds;
      const affectedSet = new Set<string>();

      if (nextAssignedUserIds !== undefined) {
        const prevSet = new Set(prevUserIds);
        const nextSet = new Set(nextAssignedUserIds);
        let membershipChanged = prevSet.size !== nextSet.size;
        if (!membershipChanged) {
          for (const uid of nextSet) {
            if (!prevSet.has(uid)) {
              membershipChanged = true;
              break;
            }
          }
        }
        if (membershipChanged) {
          if (nextAssignedUserIds.length > 0) {
            const missingErr = await verifyUsersExist(tx, nextAssignedUserIds);
            if (missingErr) {
              return {
                kind: "error",
                status: 400,
                code: "bad_request",
                message: missingErr,
              };
            }
          }
          await tx.query(
            `DELETE FROM user_subscriptions WHERE subscription_id = $1`,
            [subId]
          );
          for (const uid of nextAssignedUserIds) {
            await tx.query(
              `INSERT INTO user_subscriptions (user_id, subscription_id)
               VALUES ($1, $2)
               ON CONFLICT (user_id, subscription_id) DO NOTHING`,
              [uid, subId]
            );
          }
          finalUserIds = nextAssignedUserIds;
          changedFields.push("assignedUserIds");
          for (const uid of prevSet) {
            if (!nextSet.has(uid)) affectedSet.add(uid);
          }
          for (const uid of nextSet) {
            if (!prevSet.has(uid)) affectedSet.add(uid);
          }
        }
      }

      if (clientVisibleChanged) {
        for (const uid of prevUserIds) affectedSet.add(uid);
        for (const uid of finalUserIds) affectedSet.add(uid);
      }

      const updRes = yamlUpdate
        ? await tx.query<SubscriptionMetaRow>(
            `UPDATE subscriptions
             SET name = $2,
                 source_type = $3,
                 source_url = $4,
                 raw_yaml = $5,
                 proxy_count = $6,
                 group_count = $7,
                 rule_count = $8,
                 upload_bytes = $9,
                 download_bytes = $10,
                 total_bytes = $11,
                 expire_at = $12,
                 status = $13,
                 is_default = $14,
                 last_fetched_at = $15,
                 content_hash = $16,
                 updated_at = NOW()
             WHERE id = $1
             RETURNING ${SUBSCRIPTION_META_COLS}`,
            [
              subId,
              finalName,
              finalSourceType,
              finalSourceUrl,
              yamlUpdate.rawYaml,
              yamlUpdate.proxyCount,
              yamlUpdate.groupCount,
              yamlUpdate.ruleCount,
              finalUploadBytes,
              finalDownloadBytes,
              finalTotalBytes,
              finalExpireAt,
              finalStatus,
              finalIsDefault,
              finalLastFetchedAt,
              yamlUpdate.contentHash,
            ]
          )
        : await tx.query<SubscriptionMetaRow>(
            `UPDATE subscriptions
             SET name = $2,
                 source_type = $3,
                 source_url = $4,
                 upload_bytes = $5,
                 download_bytes = $6,
                 total_bytes = $7,
                 expire_at = $8,
                 status = $9,
                 is_default = $10,
                 last_fetched_at = $11,
                 updated_at = NOW()
             WHERE id = $1
             RETURNING ${SUBSCRIPTION_META_COLS}`,
            [
              subId,
              finalName,
              finalSourceType,
              finalSourceUrl,
              finalUploadBytes,
              finalDownloadBytes,
              finalTotalBytes,
              finalExpireAt,
              finalStatus,
              finalIsDefault,
              finalLastFetchedAt,
            ]
          );
      const updated = updRes.rows[0]!;

      const affectedUserIds = [...affectedSet];
      const affectedUsers =
        affectedUserIds.length > 0
          ? await bumpUsersSyncVersion(tx, affectedUserIds)
          : 0;

      await writeAuditLog(tx, {
        actorUserId: admin.id,
        actorType: "admin",
        actorName: admin.username,
        action: "admin.subscription_updated",
        targetType: "subscription",
        targetId: subId,
        detail: {
          name: updated.name,
          status: updated.status,
          changedFields,
          affectedUsers,
        },
      });

      return {
        kind: "ok",
        subscription: subscriptionToAdminView(updated, finalUserIds),
        affectedUsers,
      };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "更新订阅失败");
  }

  if (outcome.kind === "error") {
    return jsonError(c, outcome.status, outcome.code, outcome.message);
  }

  await pgCacheInvalidateNamespaces(db, [
    CACHE_NS_BOOTSTRAP,
    ...(outcome.affectedUsers > 0 ? [CACHE_NS_CLIENT_SYNC] : []),
  ]);

  return jsonOk(
    c,
    {
      subscription: outcome.subscription,
      affectedUsers: outcome.affectedUsers,
    },
    200
  );
}

// POST /api/v1/admin/subscriptions/:id/refresh
export async function handleAdminRefreshSubscription(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const subId = (c.req.param("id") ?? "").trim();
  const idErr = validateSubscriptionId(subId);
  if (idErr) {
    return jsonError(c, 400, "bad_request", idErr);
  }

  const db = services.getDb();
  const admin = auth.admin;

  let existing: SubscriptionMetaRow | undefined;
  try {
    const res = await db.query<SubscriptionMetaRow>(
      `SELECT ${SUBSCRIPTION_META_COLS} FROM subscriptions WHERE id = $1`,
      [subId]
    );
    existing = res.rows[0];
  } catch {
    return jsonError(c, 500, "internal_error", "读取订阅失败");
  }

  if (!existing) {
    return jsonError(c, 404, "not_found", "订阅不存在");
  }
  if (existing.source_type !== "url" || !existing.source_url) {
    return jsonError(
      c,
      400,
      "bad_request",
      "仅远程 URL 来源的订阅支持服务端拉取更新"
    );
  }
  const targetUrl = existing.source_url;

  const fetched = await fetchRemoteSubscription(
    targetUrl,
    services.fetchSubscription
  );
  if (!fetched.ok) {
    return jsonError(
      c,
      fetched.status,
      fetched.status === 400 ? "bad_request" : "upstream_error",
      fetched.error
    );
  }

  type RefreshOutcome =
    | { kind: "not_found" }
    | { kind: "conflict"; message: string }
    | {
        kind: "ok";
        subscription: AdminSubscriptionView;
        affectedUsers: number;
      };

  let outcome: RefreshOutcome;
  try {
    outcome = await db.withTransaction<RefreshOutcome>(async (tx) => {
      const lockRes = await tx.query<SubscriptionMetaRow>(
        `SELECT ${SUBSCRIPTION_META_COLS} FROM subscriptions WHERE id = $1 FOR UPDATE`,
        [subId]
      );
      const locked = lockRes.rows[0];
      if (!locked) {
        return { kind: "not_found" };
      }
      if (locked.source_type !== "url" || locked.source_url !== targetUrl) {
        return {
          kind: "conflict",
          message: "拉取期间订阅来源或远程地址已被并发修改，请重新拉取",
        };
      }

      const updRes = await tx.query<SubscriptionMetaRow>(
        `UPDATE subscriptions
         SET raw_yaml = $2,
             proxy_count = $3,
             group_count = $4,
             rule_count = $5,
             upload_bytes = $6,
             download_bytes = $7,
             total_bytes = $8,
             expire_at = $9,
             content_hash = $10,
             last_fetched_at = NOW(),
             updated_at = NOW()
         WHERE id = $1
         RETURNING ${SUBSCRIPTION_META_COLS}`,
        [
          subId,
          fetched.rawYaml,
          fetched.proxyCount,
          fetched.groupCount,
          fetched.ruleCount,
          fetched.uploadBytes,
          fetched.downloadBytes,
          fetched.totalBytes,
          fetched.expireAt,
          fetched.contentHash,
        ]
      );
      const updated = updRes.rows[0];
      if (!updated) {
        return { kind: "not_found" };
      }

      const assignedUserIds = await listSubscriptionAssignedUserIds(tx, subId);
      const affectedUsers =
        assignedUserIds.length > 0
          ? await bumpUsersSyncVersion(tx, assignedUserIds)
          : 0;

      await writeAuditLog(tx, {
        actorUserId: admin.id,
        actorType: "admin",
        actorName: admin.username,
        action: "admin.subscription_refreshed",
        targetType: "subscription",
        targetId: subId,
        detail: {
          name: updated.name,
          proxyCount: fetched.proxyCount,
          groupCount: fetched.groupCount,
          ruleCount: fetched.ruleCount,
          affectedUsers,
        },
      });

      return {
        kind: "ok",
        subscription: subscriptionToAdminView(updated, assignedUserIds),
        affectedUsers,
      };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "保存拉取结果失败");
  }

  if (outcome.kind === "not_found") {
    return jsonError(c, 404, "not_found", "订阅不存在");
  }
  if (outcome.kind === "conflict") {
    return jsonError(c, 409, "conflict", outcome.message);
  }

  await pgCacheInvalidateNamespaces(db, [
    CACHE_NS_BOOTSTRAP,
    ...(outcome.affectedUsers > 0 ? [CACHE_NS_CLIENT_SYNC] : []),
  ]);

  return jsonOk(
    c,
    {
      subscription: outcome.subscription,
      affectedUsers: outcome.affectedUsers,
    },
    200
  );
}

// DELETE /api/v1/admin/subscriptions/:id
export async function handleAdminDeleteSubscription(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const subId = (c.req.param("id") ?? "").trim();
  const idErr = validateSubscriptionId(subId);
  if (idErr) {
    return jsonError(c, 400, "bad_request", idErr);
  }

  const db = services.getDb();
  const admin = auth.admin;

  type DeleteOutcome =
    | { kind: "not_found" }
    | { kind: "ok"; affectedUsers: number };

  let outcome: DeleteOutcome;
  try {
    outcome = await db.withTransaction<DeleteOutcome>(async (tx) => {
      const foundRes = await tx.query<{ name: string }>(
        `SELECT name FROM subscriptions WHERE id = $1 FOR UPDATE`,
        [subId]
      );
      const found = foundRes.rows[0];
      if (!found) {
        return { kind: "not_found" };
      }

      const assignedUserIds = await listSubscriptionAssignedUserIds(tx, subId);
      const affectedUsers =
        assignedUserIds.length > 0
          ? await bumpUsersSyncVersion(tx, assignedUserIds)
          : 0;

      await tx.query(`DELETE FROM subscriptions WHERE id = $1`, [subId]);

      await writeAuditLog(tx, {
        actorUserId: admin.id,
        actorType: "admin",
        actorName: admin.username,
        action: "admin.subscription_deleted",
        targetType: "subscription",
        targetId: subId,
        detail: {
          name: found.name,
          affectedUsers,
        },
      });

      return { kind: "ok", affectedUsers };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "删除订阅失败");
  }

  if (outcome.kind === "not_found") {
    return jsonError(c, 404, "not_found", "订阅不存在");
  }

  await pgCacheInvalidateNamespaces(db, [
    CACHE_NS_BOOTSTRAP,
    ...(outcome.affectedUsers > 0 ? [CACHE_NS_CLIENT_SYNC] : []),
  ]);

  return jsonOk(c, { ok: true, affectedUsers: outcome.affectedUsers }, 200);
}

// PUT /api/v1/admin/accounts/:id/subscriptions/:subId
export async function handleAdminGrantAccountSubscription(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const accountId = (c.req.param("id") ?? "").trim();
  const subId = (c.req.param("subId") ?? "").trim();
  if (!isValidUUID(accountId)) {
    return jsonError(c, 400, "bad_request", "无效的账号 ID");
  }
  const subIdErr = validateSubscriptionId(subId);
  if (subIdErr) {
    return jsonError(c, 400, "bad_request", subIdErr);
  }

  const db = services.getDb();
  const admin = auth.admin;

  type GrantOutcome =
    | { kind: "error"; status: 404; code: string; message: string }
    | {
        kind: "ok";
        userId: string;
        subscriptionIds: string[];
        syncVersion: number;
      };

  let outcome: GrantOutcome;
  try {
    outcome = await db.withTransaction<GrantOutcome>(async (tx) => {
      const userCheck = await tx.query<{ id: string }>(
        `SELECT id FROM users WHERE id = $1 FOR UPDATE`,
        [accountId]
      );
      if (userCheck.rows.length === 0) {
        return {
          kind: "error",
          status: 404,
          code: "not_found",
          message: "账号不存在",
        };
      }

      const subCheck = await tx.query<{ id: string; name: string }>(
        `SELECT id, name FROM subscriptions WHERE id = $1`,
        [subId]
      );
      const sub = subCheck.rows[0];
      if (!sub) {
        return {
          kind: "error",
          status: 404,
          code: "not_found",
          message: "订阅不存在",
        };
      }

      await tx.query(
        `INSERT INTO user_subscriptions (user_id, subscription_id)
         VALUES ($1, $2)
         ON CONFLICT (user_id, subscription_id) DO NOTHING`,
        [accountId, subId]
      );

      const verRes = await tx.query<{ sync_version: number | string }>(
        `UPDATE users SET sync_version = sync_version + 1, updated_at = NOW()
         WHERE id = $1 RETURNING sync_version`,
        [accountId]
      );
      const syncVersion = Number(verRes.rows[0]?.sync_version ?? 1);
      const subscriptionIds = await listUserSubscriptionIds(tx, accountId);

      await writeAuditLog(tx, {
        actorUserId: admin.id,
        actorType: "admin",
        actorName: admin.username,
        action: "admin.account_subscription_granted",
        targetType: "user",
        targetId: accountId,
        detail: { subscriptionId: subId, subscriptionName: sub.name },
      });

      return {
        kind: "ok",
        userId: accountId,
        subscriptionIds,
        syncVersion,
      };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "分配订阅失败");
  }

  if (outcome.kind === "error") {
    return jsonError(c, outcome.status, outcome.code, outcome.message);
  }

  await pgCacheInvalidateNamespaces(db, [
    CACHE_NS_BOOTSTRAP,
    CACHE_NS_CLIENT_SYNC,
  ]);

  return jsonOk(
    c,
    {
      userId: outcome.userId,
      subscriptionIds: outcome.subscriptionIds,
      syncVersion: outcome.syncVersion,
    },
    200
  );
}

// DELETE /api/v1/admin/accounts/:id/subscriptions/:subId
export async function handleAdminRevokeAccountSubscription(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const accountId = (c.req.param("id") ?? "").trim();
  const subId = (c.req.param("subId") ?? "").trim();
  if (!isValidUUID(accountId)) {
    return jsonError(c, 400, "bad_request", "无效的账号 ID");
  }
  const subIdErr = validateSubscriptionId(subId);
  if (subIdErr) {
    return jsonError(c, 400, "bad_request", subIdErr);
  }

  const db = services.getDb();
  const admin = auth.admin;

  type RevokeOutcome =
    | { kind: "not_found" }
    | {
        kind: "ok";
        userId: string;
        subscriptionIds: string[];
        syncVersion: number;
      };

  let outcome: RevokeOutcome;
  try {
    outcome = await db.withTransaction<RevokeOutcome>(async (tx) => {
      const userCheck = await tx.query<{ id: string }>(
        `SELECT id FROM users WHERE id = $1 FOR UPDATE`,
        [accountId]
      );
      if (userCheck.rows.length === 0) {
        return { kind: "not_found" };
      }

      const subCheck = await tx.query<{ id: string; name: string }>(
        `SELECT id, name FROM subscriptions WHERE id = $1`,
        [subId]
      );
      const subName = subCheck.rows[0]?.name;

      await tx.query(
        `DELETE FROM user_subscriptions WHERE user_id = $1 AND subscription_id = $2`,
        [accountId, subId]
      );

      const verRes = await tx.query<{ sync_version: number | string }>(
        `UPDATE users SET sync_version = sync_version + 1, updated_at = NOW()
         WHERE id = $1 RETURNING sync_version`,
        [accountId]
      );
      const syncVersion = Number(verRes.rows[0]?.sync_version ?? 1);
      const subscriptionIds = await listUserSubscriptionIds(tx, accountId);

      await writeAuditLog(tx, {
        actorUserId: admin.id,
        actorType: "admin",
        actorName: admin.username,
        action: "admin.account_subscription_revoked",
        targetType: "user",
        targetId: accountId,
        detail: subName
          ? { subscriptionId: subId, subscriptionName: subName }
          : { subscriptionId: subId },
      });

      return {
        kind: "ok",
        userId: accountId,
        subscriptionIds,
        syncVersion,
      };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "撤销订阅失败");
  }

  if (outcome.kind === "not_found") {
    return jsonError(c, 404, "not_found", "账号不存在");
  }

  await pgCacheInvalidateNamespaces(db, [
    CACHE_NS_BOOTSTRAP,
    CACHE_NS_CLIENT_SYNC,
  ]);

  return jsonOk(
    c,
    {
      userId: outcome.userId,
      subscriptionIds: outcome.subscriptionIds,
      syncVersion: outcome.syncVersion,
    },
    200
  );
}
