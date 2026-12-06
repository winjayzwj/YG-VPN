import { neon, Pool, type PoolClient } from "@neondatabase/serverless";
import type {
  AdminAccountView,
  AdminCurrentUserView,
  AdminNodeView,
  AdminRow,
  AdminView,
  AuditActorType,
  AuditLogRow,
  AuditLogView,
  ClientNodeView,
  DeviceRow,
  DeviceView,
  NodeRow,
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

export const ADMIN_SELECT_COLS =
  "id, username, email, role, status, password_hash, failed_login_attempts, locked_until, last_login_at, created_at, updated_at";

export const USER_SELECT_COLS =
  "id, username, email, role, is_admin, status, password_hash, max_devices, expires_at, sync_version, failed_login_attempts, locked_until, created_at, updated_at";

export const NODE_SELECT_COLS =
  "id, name, region_code, server_label, exit_ip, status, latency_ms, protocols, wireguard_config, extra_proxies_yaml, protocol_type, endpoint_host, endpoint_port, relay_json, sort_order, created_at, updated_at";

export const DEVICE_SELECT_COLS =
  "id, user_id, device_fingerprint, device_name, os_version, tunnel_ip, wg_public_key, refresh_token_hash, last_seen_at, revoked_at, created_at";

export const CACHE_NS_BOOTSTRAP = "bootstrap";
export const CACHE_NS_CLIENT_SYNC = "client_sync";
export const CACHE_NS_NODE_PROBE = "node_probe";

export const CACHE_KEY_BOOTSTRAP = "admin:bootstrap:v1";
export const CACHE_TTL_BOOTSTRAP_SEC = 30;
export const CACHE_TTL_CLIENT_SYNC_SEC = 120;
export const CACHE_TTL_NODE_PROBE_SEC = 300;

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
  private readonly connectionString: string;
  private readonly httpSql: ReturnType<typeof neon<false, true>>;
  private pool: Pool | null = null;

  constructor(connectionString: string) {
    this.connectionString = connectionString;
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

export function userToSummary(u: UserRow): UserSummary {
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
  };
}

export function deviceToView(d: DeviceRow, currentDeviceId: string): DeviceView {
  return {
    id: d.id,
    deviceName: d.device_name,
    osVersion: d.os_version,
    tunnelIP: d.tunnel_ip,
    lastSeenAt: formatRFC3339(d.last_seen_at),
    isCurrent: currentDeviceId !== "" && d.id === currentDeviceId,
  };
}

export function nodeToClientView(n: NodeRow, isDefault: boolean): ClientNodeView {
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
  };
}

export function nodeToAdminView(n: NodeRow, assignedCount: number): AdminNodeView {
  const hasWG = stripBom(n.wireguard_config ?? "").trim() !== "";
  const hasExtra =
    n.extra_proxies_yaml !== null &&
    stripBom(n.extra_proxies_yaml).trim() !== "";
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
    createdAt: formatRFC3339(n.created_at),
    updatedAt: formatRFC3339(n.updated_at),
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

export async function buildAdminAccountView(
  q: DbQueryable,
  u: UserRow
): Promise<AdminAccountView> {
  const [{ nodeIds, defaultNodeId }, devs] = await Promise.all([
    listUserNodeBindings(q, u.id),
    listUserActiveDevices(q, u.id),
  ]);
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
    createdAt: formatRFC3339(u.created_at),
    updatedAt: formatRFC3339(u.updated_at),
    nodeIds,
    defaultNodeId,
    devices: devs.map((d) => deviceToView(d, "")),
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
  return `${o1}.${o2}.${o3}.254`;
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
