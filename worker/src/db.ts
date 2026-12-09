import { neon, Pool, type PoolClient } from "@neondatabase/serverless";
import type {
  AdminAccountView,
  AdminCurrentUserView,
  AdminNodeView,
  AdminRow,
  AdminSubscriptionDetailView,
  AdminSubscriptionView,
  AdminSystemSettingsView,
  AdminView,
  AppReleasePlatform,
  AppReleaseRow,
  AppReleaseView,
  AuditActorType,
  AuditLogRow,
  AuditLogView,
  ClientNodeView,
  ClientSubscriptionView,
  DeviceRow,
  DeviceView,
  NodeRow,
  NodeTrafficSummary,
  QuotaWarningLevel,
  SubscriptionRow,
  TrafficTotals,
  UserNodeTrafficBreakdown,
  UserRow,
  UserSummary,
} from "./types.js";
import {
  extractWGAddressIPv4,
  formatRFC3339,
  formatRFC3339Nullable,
  parseRelayJson,
  stripBom,
} from "./validation.js";

export interface QueryResult<T = Record<string, unknown>> {
  rows: T[];
  rowCount: number;
}

export interface DbQueryable {
  query<T = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[]
  ): Promise<QueryResult<T>>;
}

export interface DbPool extends DbQueryable {
  withTransaction<T>(fn: (tx: DbQueryable) => Promise<T>): Promise<T>;
  pingLatency(): Promise<number>;
  close(): Promise<void>;
}

export const DEFAULT_NODE_MONTHLY_QUOTA_BYTES = 1_000_000_000_000;
export const MIN_NODE_MONTHLY_QUOTA_BYTES = 1_000_000_000;
export const MAX_NODE_MONTHLY_QUOTA_BYTES = 100_000_000_000_000;
export const MAX_TRAFFIC_DELTA_BYTES = 500_000_000_000;
export const DEFAULT_MAX_DEVICES = 3;
export const MIN_MAX_DEVICES = 1;
export const MAX_MAX_DEVICES = 50;
export const APP_SETTING_KEY_DEFAULT_MAX_DEVICES = "default_max_devices";
export const VALID_AVATAR_ID_RE = /^(?:|A(?:0[1-9]|[12][0-9]|30))$/;

export function isValidAvatarId(s: string): boolean {
  return VALID_AVATAR_ID_RE.test(s);
}

const ASIA_SHANGHAI_OFFSET_MS = 8 * 60 * 60 * 1000;

export function currentPeriodMonth(now: Date = new Date()): string {
  const shifted = new Date(now.getTime() + ASIA_SHANGHAI_OFFSET_MS);
  const year = shifted.getUTCFullYear();
  const month = String(shifted.getUTCMonth() + 1).padStart(2, "0");
  return `${year}-${month}`;
}

export function resolveNodeQuotaBytes(
  raw: number | string | null | undefined
): number {
  const n = Number(raw);
  if (Number.isFinite(n) && n > 0) {
    return Math.floor(n);
  }
  return DEFAULT_NODE_MONTHLY_QUOTA_BYTES;
}

export function makeTrafficTotals(
  periodMonth: string,
  rxBytes: number,
  txBytes: number
): TrafficTotals {
  const rx = Math.max(0, Math.floor(Number(rxBytes) || 0));
  const tx = Math.max(0, Math.floor(Number(txBytes) || 0));
  return {
    periodMonth,
    rxBytes: rx,
    txBytes: tx,
    totalBytes: rx + tx,
  };
}

export function makeNodeTrafficSummary(
  periodMonth: string,
  rxBytes: number,
  txBytes: number,
  monthlyQuotaBytes: number
): NodeTrafficSummary {
  const totals = makeTrafficTotals(periodMonth, rxBytes, txBytes);
  const quota = Math.max(0, Math.floor(Number(monthlyQuotaBytes) || 0));
  const usagePercent =
    quota > 0 ? Math.round((totals.totalBytes / quota) * 1000) / 10 : 0;
  let warningLevel: QuotaWarningLevel = "normal";
  if (usagePercent >= 100) {
    warningLevel = "exceeded";
  } else if (usagePercent >= 80) {
    warningLevel = "warning";
  }
  return {
    ...totals,
    monthlyQuotaBytes: quota,
    usagePercent,
    warningLevel,
  };
}

export const ADMIN_SELECT_COLS =
  "id, username, email, role, status, password_hash, failed_login_attempts, locked_until, last_login_at, created_at, updated_at";

export const USER_SELECT_COLS =
  "id, username, email, role, is_admin, status, password_hash, max_devices, expires_at, sync_version, failed_login_attempts, locked_until, avatar_id, created_at, updated_at";

export const NODE_SELECT_COLS =
  "id, name, region_code, server_label, exit_ip, status, latency_ms, protocols, wireguard_config, extra_proxies_yaml, protocol_type, endpoint_host, endpoint_port, relay_json, sort_order, monthly_quota_bytes, created_at, updated_at";

/** Admin list row: config presence flags computed in SQL instead of shipping full config text. */
export type NodeListRow = Omit<NodeRow, "wireguard_config" | "extra_proxies_yaml"> & {
  has_wg: boolean;
  has_extra: boolean;
};

export const DEVICE_SELECT_COLS =
  "id, user_id, device_fingerprint, device_name, os_version, tunnel_ip, wg_public_key, refresh_token_hash, last_seen_at, revoked_at, created_at";

export const SUBSCRIPTION_META_COLS =
  "id, name, source_type, source_url, proxy_count, group_count, rule_count, upload_bytes, download_bytes, total_bytes, expire_at, status, is_default, last_fetched_at, content_hash, created_at, updated_at";

export const SUBSCRIPTION_FULL_COLS =
  "id, name, source_type, source_url, raw_yaml, proxy_count, group_count, rule_count, upload_bytes, download_bytes, total_bytes, expire_at, status, is_default, last_fetched_at, content_hash, created_at, updated_at";

export const CACHE_NS_BOOTSTRAP = "bootstrap";
export const CACHE_NS_CLIENT_SYNC = "client_sync";
export const CACHE_NS_NODE_PROBE = "node_probe";
export const CACHE_NS_APP_RELEASE = "app_release";
export const CACHE_NS_NODE_ENROLL = "node_enroll";

export const CACHE_KEY_BOOTSTRAP = "admin:bootstrap:v1";
export const CACHE_TTL_BOOTSTRAP_SEC = 30;
export const CACHE_TTL_CLIENT_SYNC_SEC = 120;
export const CACHE_TTL_NODE_PROBE_SEC = 300;
export const CACHE_TTL_APP_RELEASE_SEC = 60;

export const APP_RELEASE_SELECT_COLS =
  "id, platform, version, build, download_url, sha256, release_notes, force_update, is_active, published_by, published_at, updated_at";

export function appReleaseCacheKey(platform: AppReleasePlatform = "macos"): string {
  return `client:release:${platform}:v1`;
}

export function appReleaseListCacheKey(
  platform: AppReleasePlatform = "macos",
  limit = 30
): string {
  const safeLimit = Math.max(1, Math.min(50, Math.floor(limit)));
  return `client:releases:${platform}:${safeLimit}:v1`;
}

export function clientSyncCacheKey(userId: string, syncVersion: number): string {
  return `client:sync:${userId}:v${syncVersion}`;
}

export function nodeProbeCacheKey(nodeId: string): string {
  return `node:probe:${nodeId}`;
}

export type PgCacheGetResult<T> =
  | { hit: true; value: T }
  | { hit: false };

export class NeonDatabase implements DbPool {
  readonly schemaCacheKey: string;
  private readonly connectionString: string;
  private readonly httpSql: ReturnType<typeof neon<false, true>>;
  private pool: Pool | null = null;

  constructor(connectionString: string) {
    this.connectionString = connectionString;
    this.schemaCacheKey = connectionString;
    // Use low-latency HTTP fetch for single queries; only open a WebSocket Pool for multi-statement transactions.
    this.httpSql = neon(connectionString, { fullResults: true });
  }

  private getPool(): Pool {
    if (!this.pool) {
      this.pool = new Pool({ connectionString: this.connectionString });
    }
    return this.pool;
  }

  async query<T = Record<string, unknown>>(
    sql: string,
    params: readonly unknown[] = []
  ): Promise<QueryResult<T>> {
    const res = await this.httpSql.query(sql, [...params]);
    return {
      rows: res.rows as T[],
      rowCount: res.rowCount ?? res.rows.length,
    };
  }

  async withTransaction<T>(fn: (tx: DbQueryable) => Promise<T>): Promise<T> {
    const client: PoolClient = await this.getPool().connect();
    const tx: DbQueryable = {
      async query<R = Record<string, unknown>>(
        sql: string,
        params: readonly unknown[] = []
      ): Promise<QueryResult<R>> {
        const res = await client.query(sql, [...params]);
        return {
          rows: res.rows as R[],
          rowCount: res.rowCount ?? res.rows.length,
        };
      },
    };
    try {
      await client.query("BEGIN");
      const result = await fn(tx);
      await client.query("COMMIT");
      return result;
    } catch (err) {
      try {
        await client.query("ROLLBACK");
      } catch {
        // Ignore rollback failure when connection is already broken.
      }
      throw err;
    } finally {
      client.release();
    }
  }

  async pingLatency(): Promise<number> {
    const start = Date.now();
    await this.httpSql.query("SELECT 1", []);
    return Date.now() - start;
  }

  async close(): Promise<void> {
    if (this.pool) {
      const p = this.pool;
      this.pool = null;
      await p.end();
    }
  }
}

const EXTENDED_SCHEMA_STATEMENTS: readonly string[] = [
  `ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_id TEXT NOT NULL DEFAULT ''`,
  `ALTER TABLE nodes ADD COLUMN IF NOT EXISTS monthly_quota_bytes BIGINT NOT NULL DEFAULT ${DEFAULT_NODE_MONTHLY_QUOTA_BYTES}`,
  `CREATE TABLE IF NOT EXISTS traffic_usage_monthly (
    period_month TEXT NOT NULL,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    rx_bytes BIGINT NOT NULL DEFAULT 0,
    tx_bytes BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (period_month, node_id, user_id, device_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_traffic_monthly_period_node ON traffic_usage_monthly (period_month, node_id)`,
  `CREATE INDEX IF NOT EXISTS idx_traffic_monthly_period_user ON traffic_usage_monthly (period_month, user_id)`,
  `CREATE TABLE IF NOT EXISTS subscriptions (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    source_type TEXT NOT NULL DEFAULT 'upload',
    source_url TEXT,
    raw_yaml TEXT NOT NULL,
    proxy_count INTEGER NOT NULL DEFAULT 0,
    group_count INTEGER NOT NULL DEFAULT 0,
    rule_count INTEGER NOT NULL DEFAULT 0,
    upload_bytes BIGINT NOT NULL DEFAULT 0,
    download_bytes BIGINT NOT NULL DEFAULT 0,
    total_bytes BIGINT NOT NULL DEFAULT 0,
    expire_at TIMESTAMPTZ,
    status TEXT NOT NULL DEFAULT 'active',
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    last_fetched_at TIMESTAMPTZ,
    content_hash TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
  `CREATE TABLE IF NOT EXISTS user_subscriptions (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    subscription_id TEXT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, subscription_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_user_subscriptions_sub_id ON user_subscriptions (subscription_id)`,
  `CREATE TABLE IF NOT EXISTS app_releases (
    id TEXT PRIMARY KEY,
    platform TEXT NOT NULL DEFAULT 'macos',
    version TEXT NOT NULL,
    build INTEGER NOT NULL DEFAULT 1,
    download_url TEXT NOT NULL,
    sha256 TEXT NOT NULL DEFAULT '',
    release_notes TEXT NOT NULL DEFAULT '',
    force_update BOOLEAN NOT NULL DEFAULT FALSE,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    published_by TEXT NOT NULL DEFAULT '',
    published_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
  `CREATE INDEX IF NOT EXISTS idx_app_releases_platform_active ON app_releases (platform, is_active, published_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_subscriptions_source_url ON subscriptions (source_url) WHERE source_type = 'url'`,
  `CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`,
];

const EXTENDED_SCHEMA_CHECK_SQL = `SELECT
  to_regclass('traffic_usage_monthly') IS NOT NULL AS has_traffic_usage_monthly,
  to_regclass('subscriptions') IS NOT NULL AS has_subscriptions,
  to_regclass('user_subscriptions') IS NOT NULL AS has_user_subscriptions,
  to_regclass('app_releases') IS NOT NULL AS has_app_releases,
  to_regclass('app_settings') IS NOT NULL AS has_app_settings,
  to_regclass('idx_subscriptions_source_url') IS NOT NULL AS has_subscriptions_source_url_idx,
  EXISTS (
    SELECT 1 FROM pg_attribute
    WHERE attrelid = to_regclass('users') AND attname = 'avatar_id' AND NOT attisdropped
  ) AS has_users_avatar_id,
  EXISTS (
    SELECT 1 FROM pg_attribute
    WHERE attrelid = to_regclass('nodes') AND attname = 'monthly_quota_bytes' AND NOT attisdropped
  ) AS has_nodes_monthly_quota_bytes`;

interface ExtendedSchemaCheckRow {
  has_traffic_usage_monthly: boolean;
  has_subscriptions: boolean;
  has_user_subscriptions: boolean;
  has_app_releases: boolean;
  has_app_settings: boolean;
  has_subscriptions_source_url_idx: boolean;
  has_users_avatar_id: boolean;
  has_nodes_monthly_quota_bytes: boolean;
}

const schemaReadyByUrl = new Map<string, Promise<void>>();
const schemaReadyByPool = new WeakMap<DbPool, Promise<void>>();

async function runExtendedSchemaMigrations(db: DbPool): Promise<void> {
  // Fast lock-free read-only check: skip DDL (and its ACCESS EXCLUSIVE locks) when schema is already ready.
  const checkRes = await db.query<ExtendedSchemaCheckRow>(
    EXTENDED_SCHEMA_CHECK_SQL
  );
  const check = checkRes.rows[0];
  if (
    check &&
    Boolean(check.has_traffic_usage_monthly) &&
    Boolean(check.has_subscriptions) &&
    Boolean(check.has_user_subscriptions) &&
    Boolean(check.has_app_releases) &&
    Boolean(check.has_app_settings) &&
    Boolean(check.has_subscriptions_source_url_idx) &&
    Boolean(check.has_users_avatar_id) &&
    Boolean(check.has_nodes_monthly_quota_bytes)
  ) {
    return;
  }

  for (const stmt of EXTENDED_SCHEMA_STATEMENTS) {
    try {
      await db.query(stmt);
    } catch (err) {
      // Concurrent CREATE TABLE/INDEX IF NOT EXISTS can race on pg_type/pg_class unique constraints (23505).
      if (
        isUniqueViolation(err) &&
        (stmt.startsWith("CREATE TABLE IF NOT EXISTS") ||
          stmt.startsWith("CREATE INDEX IF NOT EXISTS"))
      ) {
        continue;
      }
      throw err;
    }
  }
}

export function ensureExtendedSchema(db: DbPool): Promise<void> {
  if (db instanceof NeonDatabase) {
    const key = db.schemaCacheKey;
    let pending = schemaReadyByUrl.get(key);
    if (!pending) {
      pending = runExtendedSchemaMigrations(db).catch((err) => {
        schemaReadyByUrl.delete(key);
        throw err;
      });
      schemaReadyByUrl.set(key, pending);
    }
    return pending;
  }

  let pending = schemaReadyByPool.get(db);
  if (!pending) {
    pending = runExtendedSchemaMigrations(db).catch((err) => {
      schemaReadyByPool.delete(db);
      throw err;
    });
    schemaReadyByPool.set(db, pending);
  }
  return pending;
}

export function isUniqueViolation(err: unknown): boolean {
  if (typeof err !== "object" || err === null) {
    return false;
  }
  const code = (err as { code?: unknown }).code;
  return code === "23505";
}

export function adminToCurrentUser(a: AdminRow): AdminCurrentUserView {
  return {
    id: a.id,
    username: a.username,
    email: a.email,
    role: a.role,
    isAdmin: true,
    accountType: "admin",
    status: a.status,
    lastLoginAt: formatRFC3339Nullable(a.last_login_at),
  };
}

export function adminToView(a: AdminRow): AdminView {
  return {
    id: a.id,
    username: a.username,
    email: a.email,
    role: a.role,
    status: a.status,
    lastLoginAt: formatRFC3339Nullable(a.last_login_at),
    createdAt: formatRFC3339(a.created_at),
    updatedAt: formatRFC3339(a.updated_at),
  };
}

export function userToSummary(
  u: UserRow,
  monthlyTraffic?: TrafficTotals
): UserSummary {
  const summary: UserSummary = {
    id: u.id,
    username: u.username,
    email: u.email,
    role: u.role,
    isAdmin: false,
    accountType: "user",
    status: u.status,
    maxDevices: Number(u.max_devices),
    expiresAt: formatRFC3339Nullable(u.expires_at),
    syncVersion: Number(u.sync_version),
    avatarId: u.avatar_id ?? "",
  };
  if (monthlyTraffic !== undefined) {
    summary.monthlyTraffic = monthlyTraffic;
  }
  return summary;
}

export function deviceToView(
  d: DeviceRow,
  currentDeviceId: string,
  monthlyTraffic?: TrafficTotals
): DeviceView {
  const view: DeviceView = {
    id: d.id,
    deviceName: d.device_name,
    osVersion: d.os_version,
    tunnelIP: d.tunnel_ip,
    lastSeenAt: formatRFC3339(d.last_seen_at),
    isCurrent: currentDeviceId !== "" && d.id === currentDeviceId,
  };
  if (monthlyTraffic !== undefined) {
    view.monthlyTraffic = monthlyTraffic;
  }
  return view;
}

export function nodeToClientView(
  n: NodeRow,
  isDefault: boolean,
  monthlyTraffic?: NodeTrafficSummary,
  periodMonth?: string
): ClientNodeView {
  const monthlyQuotaBytes = resolveNodeQuotaBytes(n.monthly_quota_bytes);
  const traffic =
    monthlyTraffic ??
    makeNodeTrafficSummary(
      periodMonth ?? currentPeriodMonth(),
      0,
      0,
      monthlyQuotaBytes
    );
  return {
    id: n.id,
    name: n.name,
    regionCode: n.region_code,
    serverLabel: n.server_label,
    exitIP: n.exit_ip,
    status: n.status,
    latencyMs: n.latency_ms === null ? null : Number(n.latency_ms),
    protocols: Array.isArray(n.protocols) ? [...n.protocols] : [],
    wireGuardConfig: n.wireguard_config,
    extraProxiesYAML: n.extra_proxies_yaml,
    protocolType: n.protocol_type,
    endpointHost: n.endpoint_host,
    endpointPort: n.endpoint_port === null ? null : Number(n.endpoint_port),
    relay: parseRelayJson(n.relay_json),
    isDefault,
    monthlyQuotaBytes,
    monthlyTraffic: traffic,
  };
}

export function nodeToAdminView(
  n: NodeRow | NodeListRow,
  assignedCount: number,
  monthlyTraffic?: NodeTrafficSummary,
  periodMonth?: string
): AdminNodeView {
  const hasWG =
    "has_wg" in n ? Boolean(n.has_wg) : stripBom(n.wireguard_config ?? "").trim() !== "";
  const hasExtra =
    "has_extra" in n
      ? Boolean(n.has_extra)
      : n.extra_proxies_yaml !== null && stripBom(n.extra_proxies_yaml).trim() !== "";
  const monthlyQuotaBytes = resolveNodeQuotaBytes(n.monthly_quota_bytes);
  const traffic =
    monthlyTraffic ??
    makeNodeTrafficSummary(
      periodMonth ?? currentPeriodMonth(),
      0,
      0,
      monthlyQuotaBytes
    );
  return {
    id: n.id,
    name: n.name,
    regionCode: n.region_code,
    serverLabel: n.server_label,
    exitIP: n.exit_ip,
    status: n.status,
    latencyMs: n.latency_ms === null ? null : Number(n.latency_ms),
    protocols: Array.isArray(n.protocols) ? [...n.protocols] : [],
    hasWireGuard: hasWG,
    hasExtraProxies: hasExtra,
    protocolType: n.protocol_type,
    endpointHost: n.endpoint_host,
    endpointPort: n.endpoint_port === null ? null : Number(n.endpoint_port),
    relay: parseRelayJson(n.relay_json),
    sortOrder: Number(n.sort_order),
    assignedCount: Number(assignedCount),
    monthlyQuotaBytes,
    monthlyTraffic: traffic,
    createdAt: formatRFC3339(n.created_at),
    updatedAt: formatRFC3339(n.updated_at),
  };
}

export function subscriptionToAdminView(
  s: Omit<SubscriptionRow, "raw_yaml">,
  assignedUserIds: readonly string[]
): AdminSubscriptionView {
  return {
    id: s.id,
    name: s.name,
    sourceType: s.source_type,
    sourceUrl: s.source_url ?? null,
    proxyCount: Number(s.proxy_count ?? 0),
    groupCount: Number(s.group_count ?? 0),
    ruleCount: Number(s.rule_count ?? 0),
    uploadBytes: Math.max(0, Math.floor(Number(s.upload_bytes ?? 0))),
    downloadBytes: Math.max(0, Math.floor(Number(s.download_bytes ?? 0))),
    totalBytes: Math.max(0, Math.floor(Number(s.total_bytes ?? 0))),
    expireAt: formatRFC3339Nullable(s.expire_at),
    status: s.status === "disabled" ? "disabled" : "active",
    isDefault: Boolean(s.is_default),
    lastFetchedAt: formatRFC3339Nullable(s.last_fetched_at),
    contentHash: s.content_hash ?? "",
    assignedUserIds: [...assignedUserIds],
    assignedCount: assignedUserIds.length,
    createdAt: formatRFC3339(s.created_at),
    updatedAt: formatRFC3339(s.updated_at),
  };
}

export function subscriptionToAdminDetailView(
  s: SubscriptionRow,
  assignedUserIds: readonly string[]
): AdminSubscriptionDetailView {
  return {
    ...subscriptionToAdminView(s, assignedUserIds),
    rawYaml: s.raw_yaml,
  };
}

export function subscriptionToClientView(
  s: Pick<
    SubscriptionRow,
    | "id"
    | "name"
    | "raw_yaml"
    | "content_hash"
    | "proxy_count"
    | "group_count"
    | "rule_count"
    | "upload_bytes"
    | "download_bytes"
    | "total_bytes"
    | "expire_at"
    | "updated_at"
  >
): ClientSubscriptionView {
  return {
    id: s.id,
    name: s.name,
    rawYaml: s.raw_yaml,
    contentHash: s.content_hash ?? "",
    proxyCount: Number(s.proxy_count ?? 0),
    groupCount: Number(s.group_count ?? 0),
    ruleCount: Number(s.rule_count ?? 0),
    uploadBytes: Math.max(0, Math.floor(Number(s.upload_bytes ?? 0))),
    downloadBytes: Math.max(0, Math.floor(Number(s.download_bytes ?? 0))),
    totalBytes: Math.max(0, Math.floor(Number(s.total_bytes ?? 0))),
    expireAt: formatRFC3339Nullable(s.expire_at),
    updatedAt: formatRFC3339(s.updated_at),
  };
}

export function auditRowToView(row: AuditLogRow): AuditLogView {
  let detail: Record<string, unknown> = {};
  if (typeof row.detail === "string") {
    try {
      const parsed: unknown = JSON.parse(row.detail);
      if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
        detail = parsed as Record<string, unknown>;
      }
    } catch {
      detail = {};
    }
  } else if (
    typeof row.detail === "object" &&
    row.detail !== null &&
    !Array.isArray(row.detail)
  ) {
    detail = row.detail as Record<string, unknown>;
  }

  return {
    id: Number(row.id),
    actorType: row.actor_type === "user" ? "user" : "admin",
    actorName: row.actor_name,
    action: row.action,
    targetType: row.target_type,
    targetId: row.target_id,
    detail,
    createdAt: formatRFC3339(row.created_at),
  };
}

export async function getAdminById(
  q: DbQueryable,
  id: string
): Promise<AdminRow | null> {
  const res = await q.query<AdminRow>(
    `SELECT ${ADMIN_SELECT_COLS} FROM admins WHERE id = $1`,
    [id]
  );
  return res.rows[0] ?? null;
}

export async function getAdminByIdentifier(
  q: DbQueryable,
  identifier: string
): Promise<AdminRow | null> {
  const res = await q.query<AdminRow>(
    `SELECT ${ADMIN_SELECT_COLS} FROM admins WHERE LOWER(username) = LOWER($1) OR LOWER(email) = LOWER($1) LIMIT 1`,
    [identifier]
  );
  return res.rows[0] ?? null;
}

export async function getUserById(
  q: DbQueryable,
  id: string
): Promise<UserRow | null> {
  const res = await q.query<UserRow>(
    `SELECT ${USER_SELECT_COLS} FROM users WHERE id = $1`,
    [id]
  );
  return res.rows[0] ?? null;
}

export async function getUserByIdentifier(
  q: DbQueryable,
  identifier: string
): Promise<UserRow | null> {
  const res = await q.query<UserRow>(
    `SELECT ${USER_SELECT_COLS} FROM users WHERE LOWER(username) = LOWER($1) OR LOWER(email) = LOWER($1) LIMIT 1`,
    [identifier]
  );
  return res.rows[0] ?? null;
}

export async function listUserActiveDevices(
  q: DbQueryable,
  userId: string
): Promise<DeviceRow[]> {
  const res = await q.query<DeviceRow>(
    `SELECT ${DEVICE_SELECT_COLS}
     FROM devices
     WHERE user_id = $1 AND revoked_at IS NULL
     ORDER BY last_seen_at DESC, created_at DESC`,
    [userId]
  );
  return res.rows;
}

export async function listUserNodeBindings(
  q: DbQueryable,
  userId: string
): Promise<{ nodeIds: string[]; defaultNodeId: string | null }> {
  const res = await q.query<{ node_id: string; is_default: boolean }>(
    `SELECT un.node_id, un.is_default
     FROM user_nodes un
     JOIN nodes n ON n.id = un.node_id
     WHERE un.user_id = $1
     ORDER BY un.is_default DESC, n.sort_order ASC, n.name ASC`,
    [userId]
  );
  const nodeIds: string[] = [];
  let defaultNodeId: string | null = null;
  for (const row of res.rows) {
    nodeIds.push(row.node_id);
    if (row.is_default && defaultNodeId === null) {
      defaultNodeId = row.node_id;
    }
  }
  return { nodeIds, defaultNodeId };
}

export async function recordMonthlyTrafficDelta(
  q: DbQueryable,
  params: {
    periodMonth: string;
    nodeId: string;
    userId: string;
    deviceId: string;
    rxDelta: number;
    txDelta: number;
  }
): Promise<void> {
  await q.query(
    `INSERT INTO traffic_usage_monthly (period_month, node_id, user_id, device_id, rx_bytes, tx_bytes, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, NOW())
     ON CONFLICT (period_month, node_id, user_id, device_id)
     DO UPDATE SET rx_bytes = traffic_usage_monthly.rx_bytes + EXCLUDED.rx_bytes,
                   tx_bytes = traffic_usage_monthly.tx_bytes + EXCLUDED.tx_bytes,
                   updated_at = NOW()`,
    [
      params.periodMonth,
      params.nodeId,
      params.userId,
      params.deviceId,
      params.rxDelta,
      params.txDelta,
    ]
  );
}

export async function getUserMonthlyTraffic(
  q: DbQueryable,
  userId: string,
  periodMonth: string
): Promise<TrafficTotals> {
  const res = await q.query<{
    rx_bytes: number | string;
    tx_bytes: number | string;
  }>(
    `SELECT COALESCE(SUM(rx_bytes), 0)::BIGINT AS rx_bytes,
            COALESCE(SUM(tx_bytes), 0)::BIGINT AS tx_bytes
     FROM traffic_usage_monthly
     WHERE period_month = $1 AND user_id = $2`,
    [periodMonth, userId]
  );
  const row = res.rows[0];
  return makeTrafficTotals(
    periodMonth,
    Number(row?.rx_bytes ?? 0),
    Number(row?.tx_bytes ?? 0)
  );
}

export async function getUserDeviceMonthlyTrafficMap(
  q: DbQueryable,
  userId: string,
  periodMonth: string
): Promise<Map<string, TrafficTotals>> {
  const res = await q.query<{
    device_id: string;
    rx_bytes: number | string;
    tx_bytes: number | string;
  }>(
    `SELECT device_id,
            COALESCE(SUM(rx_bytes), 0)::BIGINT AS rx_bytes,
            COALESCE(SUM(tx_bytes), 0)::BIGINT AS tx_bytes
     FROM traffic_usage_monthly
     WHERE period_month = $1 AND user_id = $2
     GROUP BY device_id`,
    [periodMonth, userId]
  );
  const map = new Map<string, TrafficTotals>();
  for (const row of res.rows) {
    map.set(
      row.device_id,
      makeTrafficTotals(
        periodMonth,
        Number(row.rx_bytes ?? 0),
        Number(row.tx_bytes ?? 0)
      )
    );
  }
  return map;
}

export async function getUserNodeTrafficBreakdown(
  q: DbQueryable,
  userId: string,
  periodMonth: string
): Promise<UserNodeTrafficBreakdown[]> {
  const res = await q.query<{
    node_id: string;
    rx_bytes: number | string;
    tx_bytes: number | string;
  }>(
    `SELECT node_id,
            COALESCE(SUM(rx_bytes), 0)::BIGINT AS rx_bytes,
            COALESCE(SUM(tx_bytes), 0)::BIGINT AS tx_bytes
     FROM traffic_usage_monthly
     WHERE period_month = $1 AND user_id = $2
     GROUP BY node_id`,
    [periodMonth, userId]
  );
  return res.rows
    .map((row) => {
      const rx = Math.max(0, Math.floor(Number(row.rx_bytes ?? 0)));
      const tx = Math.max(0, Math.floor(Number(row.tx_bytes ?? 0)));
      return {
        nodeId: row.node_id,
        rxBytes: rx,
        txBytes: tx,
        totalBytes: rx + tx,
      };
    })
    .sort((a, b) => b.totalBytes - a.totalBytes || a.nodeId.localeCompare(b.nodeId));
}

export async function getNodeMonthlyTraffic(
  q: DbQueryable,
  nodeId: string,
  periodMonth: string,
  monthlyQuotaBytes: number
): Promise<NodeTrafficSummary> {
  const res = await q.query<{
    rx_bytes: number | string;
    tx_bytes: number | string;
  }>(
    `SELECT COALESCE(SUM(rx_bytes), 0)::BIGINT AS rx_bytes,
            COALESCE(SUM(tx_bytes), 0)::BIGINT AS tx_bytes
     FROM traffic_usage_monthly
     WHERE period_month = $1 AND node_id = $2`,
    [periodMonth, nodeId]
  );
  const row = res.rows[0];
  return makeNodeTrafficSummary(
    periodMonth,
    Number(row?.rx_bytes ?? 0),
    Number(row?.tx_bytes ?? 0),
    monthlyQuotaBytes
  );
}

export async function getNodesMonthlyTrafficMap(
  q: DbQueryable,
  periodMonth: string,
  nodeIds?: readonly string[]
): Promise<Map<string, { rxBytes: number; txBytes: number }>> {
  const map = new Map<string, { rxBytes: number; txBytes: number }>();
  if (nodeIds !== undefined && nodeIds.length === 0) {
    return map;
  }
  const res =
    nodeIds !== undefined
      ? await q.query<{
          node_id: string;
          rx_bytes: number | string;
          tx_bytes: number | string;
        }>(
          `SELECT node_id,
                  COALESCE(SUM(rx_bytes), 0)::BIGINT AS rx_bytes,
                  COALESCE(SUM(tx_bytes), 0)::BIGINT AS tx_bytes
           FROM traffic_usage_monthly
           WHERE period_month = $1 AND node_id = ANY($2::text[])
           GROUP BY node_id`,
          [periodMonth, nodeIds]
        )
      : await q.query<{
          node_id: string;
          rx_bytes: number | string;
          tx_bytes: number | string;
        }>(
          `SELECT node_id,
                  COALESCE(SUM(rx_bytes), 0)::BIGINT AS rx_bytes,
                  COALESCE(SUM(tx_bytes), 0)::BIGINT AS tx_bytes
           FROM traffic_usage_monthly
           WHERE period_month = $1
           GROUP BY node_id`,
          [periodMonth]
        );

  for (const row of res.rows) {
    map.set(row.node_id, {
      rxBytes: Math.max(0, Math.floor(Number(row.rx_bytes ?? 0))),
      txBytes: Math.max(0, Math.floor(Number(row.tx_bytes ?? 0))),
    });
  }
  return map;
}

export async function listPeriodTrafficRows(
  q: DbQueryable,
  periodMonth: string
): Promise<
  Array<{
    node_id: string;
    user_id: string;
    device_id: string;
    rx_bytes: number | string;
    tx_bytes: number | string;
  }>
> {
  const res = await q.query<{
    node_id: string;
    user_id: string;
    device_id: string;
    rx_bytes: number | string;
    tx_bytes: number | string;
  }>(
    `SELECT node_id, user_id, device_id, rx_bytes, tx_bytes
     FROM traffic_usage_monthly
     WHERE period_month = $1`,
    [periodMonth]
  );
  return res.rows;
}

export async function listUserSubscriptionIds(
  q: DbQueryable,
  userId: string
): Promise<string[]> {
  const res = await q.query<{ subscription_id: string }>(
    `SELECT us.subscription_id
     FROM user_subscriptions us
     JOIN subscriptions s ON s.id = us.subscription_id
     WHERE us.user_id = $1
     ORDER BY s.created_at DESC, s.name ASC`,
    [userId]
  );
  return res.rows.map((r) => r.subscription_id);
}

export async function listSubscriptionAssignedUserIds(
  q: DbQueryable,
  subscriptionId: string
): Promise<string[]> {
  const res = await q.query<{ user_id: string }>(
    `SELECT user_id FROM user_subscriptions WHERE subscription_id = $1 ORDER BY assigned_at ASC`,
    [subscriptionId]
  );
  return res.rows.map((r) => r.user_id);
}

export async function verifySubscriptionsExist(
  q: DbQueryable,
  subIds: readonly string[]
): Promise<string | null> {
  if (subIds.length === 0) {
    return null;
  }
  const res = await q.query<{ id: string }>(
    `SELECT id FROM subscriptions WHERE id = ANY($1::text[])`,
    [subIds]
  );
  const found = new Set(res.rows.map((r) => r.id));
  for (const id of subIds) {
    if (!found.has(id)) {
      return `订阅 "${id}" 不存在`;
    }
  }
  return null;
}

export async function verifyUsersExist(
  q: DbQueryable,
  userIds: readonly string[]
): Promise<string | null> {
  if (userIds.length === 0) {
    return null;
  }
  const res = await q.query<{ id: string }>(
    `SELECT id FROM users WHERE id = ANY($1::uuid[])`,
    [userIds]
  );
  const found = new Set(res.rows.map((r) => r.id));
  for (const id of userIds) {
    if (!found.has(id)) {
      return `用户 "${id}" 不存在`;
    }
  }
  return null;
}

export async function bumpUsersSyncVersion(
  q: DbQueryable,
  userIds: readonly string[]
): Promise<number> {
  if (userIds.length === 0) {
    return 0;
  }
  const res = await q.query(
    `UPDATE users SET sync_version = sync_version + 1, updated_at = NOW() WHERE id = ANY($1::uuid[])`,
    [userIds]
  );
  return res.rowCount;
}

export async function buildAdminAccountView(
  q: DbQueryable,
  u: UserRow,
  now: Date = new Date()
): Promise<AdminAccountView> {
  const periodMonth = currentPeriodMonth(now);
  const [
    { nodeIds, defaultNodeId },
    subscriptionIds,
    devs,
    monthlyTraffic,
    nodeTraffic,
    devTrafficMap,
  ] = await Promise.all([
    listUserNodeBindings(q, u.id),
    listUserSubscriptionIds(q, u.id),
    listUserActiveDevices(q, u.id),
    getUserMonthlyTraffic(q, u.id, periodMonth),
    getUserNodeTrafficBreakdown(q, u.id, periodMonth),
    getUserDeviceMonthlyTrafficMap(q, u.id, periodMonth),
  ]);
  const zeroTraffic = makeTrafficTotals(periodMonth, 0, 0);
  return {
    id: u.id,
    username: u.username,
    email: u.email,
    role: u.role,
    isAdmin: false,
    accountType: "user",
    status: u.status,
    maxDevices: Number(u.max_devices),
    expiresAt: formatRFC3339Nullable(u.expires_at),
    syncVersion: Number(u.sync_version),
    failedLoginAttempts: Number(u.failed_login_attempts),
    lockedUntil: formatRFC3339Nullable(u.locked_until),
    avatarId: u.avatar_id ?? "",
    monthlyTraffic,
    nodeTraffic,
    createdAt: formatRFC3339(u.created_at),
    updatedAt: formatRFC3339(u.updated_at),
    nodeIds,
    defaultNodeId,
    subscriptionIds,
    devices: devs.map((d) =>
      deviceToView(d, "", devTrafficMap.get(d.id) ?? zeroTraffic)
    ),
  };
}

export async function verifyNodesExist(
  q: DbQueryable,
  nodeIds: readonly string[]
): Promise<string | null> {
  if (nodeIds.length === 0) {
    return null;
  }
  const res = await q.query<{ id: string }>(
    `SELECT id FROM nodes WHERE id = ANY($1::text[])`,
    [nodeIds]
  );
  const found = new Set(res.rows.map((r) => r.id));
  for (const id of nodeIds) {
    if (!found.has(id)) {
      return `节点 "${id}" 不存在`;
    }
  }
  return null;
}

export async function insertUserNodes(
  q: DbQueryable,
  userId: string,
  nodeIds: readonly string[],
  defaultNodeId: string | null,
  grantedBy: string | null
): Promise<void> {
  if (nodeIds.length === 0) {
    return;
  }
  await q.query(
    `INSERT INTO user_nodes (user_id, node_id, is_default, granted_by)
     SELECT $1::uuid, n, n = $3::text, $4::uuid FROM unnest($2::text[]) AS n
     ON CONFLICT (user_id, node_id) DO NOTHING`,
    [userId, [...nodeIds], defaultNodeId ?? "", grantedBy]
  );
}

/** Inserts (userIds[i], subscriptionIds[i]) pairs in one statement. */
export async function insertUserSubscriptions(
  q: DbQueryable,
  userIds: readonly string[],
  subscriptionIds: readonly string[]
): Promise<void> {
  if (userIds.length === 0) {
    return;
  }
  await q.query(
    `INSERT INTO user_subscriptions (user_id, subscription_id)
     SELECT u, s FROM unnest($1::uuid[], $2::text[]) AS t(u, s)
     ON CONFLICT (user_id, subscription_id) DO NOTHING`,
    [[...userIds], [...subscriptionIds]]
  );
}

export async function allocateTunnelIP(
  q: DbQueryable,
  userId: string
): Promise<string> {
  let o1 = 10;
  let o2 = 66;
  let o3 = 66;

  const wgRes = await q.query<{ wireguard_config: string }>(
    `SELECT n.wireguard_config
     FROM user_nodes un
     JOIN nodes n ON n.id = un.node_id
     WHERE un.user_id = $1 AND n.wireguard_config <> ''
     ORDER BY un.is_default DESC, n.sort_order ASC, n.name ASC
     LIMIT 1`,
    [userId]
  );
  const wgCfg = wgRes.rows[0]?.wireguard_config ?? "";
  if (wgCfg) {
    const prefix = extractWGAddressIPv4(wgCfg);
    if (prefix) {
      [o1, o2, o3] = prefix;
    }
  }

  // Serialize tunnel IP allocation within the /16 pool across concurrent logins.
  await q.query(`SELECT pg_advisory_xact_lock($1, $2)`, [0x59475449, (o1 << 8) | o2]);

  const usedRes = await q.query<{ tunnel_ip: string }>(
    `SELECT tunnel_ip FROM devices WHERE revoked_at IS NULL AND tunnel_ip <> ''`
  );
  const used = new Set<string>();
  for (const row of usedRes.rows) {
    const clean = (row.tunnel_ip.split("/")[0] ?? "").trim();
    if (clean) {
      used.add(clean);
    }
  }

  for (let sub = o3; sub <= 254; sub++) {
    for (let host = 2; host <= 254; host++) {
      const candidate = `${o1}.${o2}.${sub}.${host}`;
      if (!used.has(candidate)) {
        return candidate;
      }
    }
  }
  throw new Error(`隧道 IP 地址池已耗尽（${o1}.${o2}.${o3}.2–${o1}.${o2}.254.254）`);
}

export async function writeAuditLog(
  q: DbQueryable,
  params: {
    actorUserId: string | null;
    actorType: AuditActorType;
    actorName: string;
    action: string;
    targetType: string;
    targetId: string;
    detail?: Record<string, unknown>;
  }
): Promise<void> {
  const detailJson = JSON.stringify(params.detail ?? {});
  try {
    await q.query(
      `INSERT INTO audit_logs (actor_user_id, actor_type, actor_name, action, target_type, target_id, detail)
       VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)`,
      [
        params.actorUserId,
        params.actorType,
        params.actorName,
        params.action,
        params.targetType,
        params.targetId,
        detailJson,
      ]
    );
  } catch (err) {
    console.error(
      JSON.stringify({
        message: "audit_log_write_failed",
        action: params.action,
        error: err instanceof Error ? err.message : String(err),
      })
    );
  }
}

function logCacheDegraded(op: string, err: unknown, extra?: Record<string, unknown>): void {
  console.error(
    JSON.stringify({
      message: "pg_cache_error",
      op,
      ...extra,
      error: err instanceof Error ? err.message : String(err),
    })
  );
}

export async function pgCacheGet<T>(
  q: DbQueryable,
  key: string
): Promise<PgCacheGetResult<T>> {
  try {
    const res = await q.query<{ payload: unknown }>(
      `SELECT payload FROM app_cache WHERE cache_key = $1 AND expires_at > NOW()`,
      [key]
    );
    const row = res.rows[0];
    if (!row) {
      return { hit: false };
    }
    let payload: unknown = row.payload;
    if (typeof payload === "string") {
      payload = JSON.parse(payload);
    }
    return { hit: true, value: payload as T };
  } catch (err) {
    logCacheDegraded("get", err, { key });
    return { hit: false };
  }
}

export async function pgCacheSet(
  q: DbQueryable,
  key: string,
  namespace: string,
  payload: unknown,
  ttlSeconds: number
): Promise<void> {
  const safeTtl = Math.max(1, Math.floor(ttlSeconds));
  try {
    const payloadJson = JSON.stringify(payload);
    await q.query(
      `INSERT INTO app_cache (cache_key, namespace, payload, expires_at, updated_at)
       VALUES ($1, $2, $3::jsonb, NOW() + ($4::int * INTERVAL '1 second'), NOW())
       ON CONFLICT (cache_key)
       DO UPDATE SET namespace = EXCLUDED.namespace,
                     payload = EXCLUDED.payload,
                     expires_at = EXCLUDED.expires_at,
                     updated_at = NOW()`,
      [key, namespace, payloadJson, safeTtl]
    );
  } catch (err) {
    logCacheDegraded("set", err, { key, namespace });
  }
}

export async function pgCacheDeleteKey(
  q: DbQueryable,
  key: string
): Promise<number> {
  try {
    const res = await q.query(
      `DELETE FROM app_cache WHERE cache_key = $1`,
      [key]
    );
    return res.rowCount;
  } catch (err) {
    logCacheDegraded("delete_key", err, { key });
    return 0;
  }
}

export async function pgCacheInvalidateNamespaces(
  q: DbQueryable,
  namespaces: readonly string[]
): Promise<number> {
  if (namespaces.length === 0) {
    return 0;
  }
  try {
    const res = await q.query(
      `DELETE FROM app_cache WHERE namespace = ANY($1::text[])`,
      [namespaces]
    );
    return res.rowCount;
  } catch (err) {
    logCacheDegraded("invalidate_namespaces", err, { namespaces });
    return 0;
  }
}

export async function pgCachePurgeExpired(q: DbQueryable): Promise<number> {
  try {
    const res = await q.query(`DELETE FROM app_cache WHERE expires_at <= NOW()`);
    return res.rowCount;
  } catch (err) {
    logCacheDegraded("purge_expired", err);
    return 0;
  }
}

export function appReleaseToView(row: AppReleaseRow): AppReleaseView {
  return {
    id: row.id,
    platform: row.platform,
    version: row.version,
    build: Math.max(1, Number(row.build) || 1),
    downloadUrl: row.download_url,
    sha256: row.sha256 ?? "",
    releaseNotes: row.release_notes ?? "",
    forceUpdate: Boolean(row.force_update),
    isActive: Boolean(row.is_active),
    publishedBy: row.published_by ?? "",
    publishedAt: formatRFC3339(row.published_at),
    updatedAt: formatRFC3339(row.updated_at),
  };
}

export async function readActiveAppRelease(q: DbQueryable, platform: AppReleasePlatform): Promise<AppReleaseView | null> {
  const res = await q.query<AppReleaseRow>(
    `SELECT ${APP_RELEASE_SELECT_COLS}
     FROM app_releases
     WHERE platform = $1 AND is_active = TRUE
     ORDER BY published_at DESC, updated_at DESC
     LIMIT 1`,
    [platform]
  );
  return res.rows[0] ? appReleaseToView(res.rows[0]) : null;
}

export async function getActiveAppRelease(
  q: DbQueryable,
  platform: AppReleasePlatform = "macos",
  defer: (task: Promise<void>) => Promise<void> = (task) => task
): Promise<{ release: AppReleaseView | null; cacheHit: boolean }> {
  const key = appReleaseCacheKey(platform);
  const cached = await pgCacheGet<{ release: AppReleaseView | null }>(q, key);
  if (cached.hit && cached.value && "release" in cached.value) {
    return { release: cached.value.release ?? null, cacheHit: true };
  }

  const release = await readActiveAppRelease(q, platform);
  await defer(
    pgCacheSet(q, key, CACHE_NS_APP_RELEASE, { release }, CACHE_TTL_APP_RELEASE_SEC)
  );
  return { release, cacheHit: false };
}

export async function listAppReleases(
  q: DbQueryable,
  platform: AppReleasePlatform = "macos",
  limit = 30
): Promise<AppReleaseView[]> {
  const safeLimit = Math.max(1, Math.min(100, Math.floor(limit)));
  const res = await q.query<AppReleaseRow>(
    `SELECT ${APP_RELEASE_SELECT_COLS}
     FROM app_releases
     WHERE platform = $1
     ORDER BY is_active DESC, published_at DESC, updated_at DESC
     LIMIT $2`,
    [platform, safeLimit]
  );
  return res.rows.map(appReleaseToView);
}

export interface ClientAppReleaseLogItem {
  id: string;
  platform: AppReleasePlatform;
  version: string;
  build: number;
  downloadUrl: string;
  sha256: string;
  releaseNotes: string;
  forceUpdate: boolean;
  isActive: boolean;
  publishedAt: string;
  updatedAt: string;
}

function toClientAppReleaseLogItem(view: AppReleaseView): ClientAppReleaseLogItem {
  return {
    id: view.id,
    platform: view.platform,
    version: view.version,
    build: view.build,
    downloadUrl: view.downloadUrl,
    sha256: view.sha256,
    releaseNotes: view.releaseNotes,
    forceUpdate: view.forceUpdate,
    isActive: view.isActive,
    publishedAt: view.publishedAt,
    updatedAt: view.updatedAt,
  };
}

export async function getCachedClientAppReleases(
  q: DbQueryable,
  platform: AppReleasePlatform = "macos",
  limit = 30,
  defer: (task: Promise<void>) => Promise<void> = (task) => task
): Promise<{
  latestRelease: ClientAppReleaseLogItem | null;
  releases: ClientAppReleaseLogItem[];
  cacheHit: boolean;
}> {
  const safeLimit = Math.max(1, Math.min(50, Math.floor(limit)));
  const key = appReleaseListCacheKey(platform, safeLimit);
  const cached = await pgCacheGet<{
    latestRelease: ClientAppReleaseLogItem | null;
    releases: ClientAppReleaseLogItem[];
  }>(q, key);
  if (cached.hit && cached.value && Array.isArray(cached.value.releases)) {
    return {
      latestRelease: cached.value.latestRelease ?? null,
      releases: cached.value.releases,
      cacheHit: true,
    };
  }

  const allViews = await listAppReleases(q, platform, safeLimit);
  const releases = allViews.map(toClientAppReleaseLogItem);
  const latestRelease = releases.find((item) => item.isActive) ?? null;
  await defer(
    pgCacheSet(
      q,
      key,
      CACHE_NS_APP_RELEASE,
      { latestRelease, releases },
      CACHE_TTL_APP_RELEASE_SEC
    )
  );
  return { latestRelease, releases, cacheHit: false };
}

interface AppSettingRow {
  key: string;
  value_json: string;
  updated_by: string;
  updated_at: Date | string;
}

export async function getSystemSettings(
  q: DbQueryable
): Promise<AdminSystemSettingsView> {
  const res = await q.query<AppSettingRow>(
    `SELECT key, value_json, updated_by, updated_at
     FROM app_settings
     WHERE key = $1`,
    [APP_SETTING_KEY_DEFAULT_MAX_DEVICES]
  );
  const row = res.rows[0];
  let defaultMaxDevices = DEFAULT_MAX_DEVICES;
  if (row) {
    try {
      const parsed = JSON.parse(row.value_json);
      const num =
        typeof parsed === "number"
          ? parsed
          : typeof parsed === "object" && parsed !== null
            ? Number((parsed as { value?: unknown }).value)
            : Number.NaN;
      if (
        Number.isSafeInteger(num) &&
        num >= MIN_MAX_DEVICES &&
        num <= MAX_MAX_DEVICES
      ) {
        defaultMaxDevices = num;
      }
    } catch {
      // Fall back to DEFAULT_MAX_DEVICES if stored JSON is malformed.
    }
  }
  return {
    defaultMaxDevices,
    minMaxDevices: MIN_MAX_DEVICES,
    maxMaxDevices: MAX_MAX_DEVICES,
    updatedBy: row?.updated_by ?? "",
    updatedAt: row ? formatRFC3339Nullable(row.updated_at) : null,
  };
}

export async function saveDefaultMaxDevices(
  q: DbQueryable,
  defaultMaxDevices: number,
  updatedBy: string
): Promise<AdminSystemSettingsView> {
  const res = await q.query<AppSettingRow>(
    `INSERT INTO app_settings (key, value_json, updated_by, updated_at)
     VALUES ($1, $2, $3, NOW())
     ON CONFLICT (key) DO UPDATE
       SET value_json = EXCLUDED.value_json,
           updated_by = EXCLUDED.updated_by,
           updated_at = NOW()
     RETURNING key, value_json, updated_by, updated_at`,
    [
      APP_SETTING_KEY_DEFAULT_MAX_DEVICES,
      JSON.stringify(defaultMaxDevices),
      updatedBy,
    ]
  );
  const row = res.rows[0];
  return {
    defaultMaxDevices,
    minMaxDevices: MIN_MAX_DEVICES,
    maxMaxDevices: MAX_MAX_DEVICES,
    updatedBy: row?.updated_by ?? updatedBy,
    updatedAt: row ? formatRFC3339Nullable(row.updated_at) : null,
  };
}
