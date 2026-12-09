import { randomUUID } from "node:crypto";
import {
  DEFAULT_NODE_MONTHLY_QUOTA_BYTES,
  type DbPool,
  type DbQueryable,
  type QueryResult,
} from "../src/db.js";
import type {
  AdminRow,
  AdminSessionRow,
  AppCacheRow,
  AppReleaseRow,
  AuditLogRow,
  DeviceRow,
  NodeRow,
  SubscriptionRow,
  SubscriptionSourceType,
  SubscriptionStatus,
  TrafficUsageMonthlyRow,
  UserRow,
} from "../src/types.js";

interface UserNodeRow {
  user_id: string;
  node_id: string;
  is_default: boolean;
  granted_at: string;
  granted_by: string | null;
}

interface UserSubscriptionRow {
  user_id: string;
  subscription_id: string;
  assigned_at: string;
}

interface AppSettingRow {
  key: string;
  value_json: string;
  updated_by: string;
  updated_at: string;
}

interface MockState {
  admins: AdminRow[];
  adminSessions: AdminSessionRow[];
  appCache: AppCacheRow[];
  appSettings: AppSettingRow[];
  users: UserRow[];
  nodes: NodeRow[];
  userNodes: UserNodeRow[];
  subscriptions: SubscriptionRow[];
  userSubscriptions: UserSubscriptionRow[];
  devices: DeviceRow[];
  trafficUsageMonthly: TrafficUsageMonthlyRow[];
  appReleases: AppReleaseRow[];
  auditLogs: AuditLogRow[];
  nextAuditId: number;
}

function uniqueError(constraint: string): Error & { code: string } {
  const err = new Error(`duplicate key value violates unique constraint "${constraint}"`) as Error & {
    code: string;
  };
  err.code = "23505";
  return err;
}

function cloneState(state: MockState): MockState {
  return structuredClone(state);
}

function normalizeSql(sql: string): string {
  return sql.replace(/\s+/g, " ").trim();
}

export class InMemoryControlPlaneDb implements DbPool {
  state: MockState = {
    admins: [],
    adminSessions: [],
    appCache: [],
    appSettings: [],
    users: [],
    nodes: [],
    userNodes: [],
    subscriptions: [],
    userSubscriptions: [],
    devices: [],
    trafficUsageMonthly: [],
    appReleases: [],
    auditLogs: [],
    nextAuditId: 1,
  };

  pingFails = false;
  failAppCache = false;
  extendedSchemaReady = false;
  failNextCreateTableWithUnique = false;
  queryLog: string[] = [];
  private readonly nowFn: () => Date;

  constructor(nowFn?: () => Date) {
    this.nowFn = nowFn ?? (() => new Date());
  }

  async pingLatency(): Promise<number> {
    if (this.pingFails) {
      throw new Error("database unreachable");
    }
    return 4;
  }

  async close(): Promise<void> {}

  async withTransaction<T>(fn: (tx: DbQueryable) => Promise<T>): Promise<T> {
    const snapshot = cloneState(this.state);
    try {
      return await fn(this);
    } catch (err) {
      this.state = snapshot;
      throw err;
    }
  }

  async query<T = Record<string, unknown>>(
    sql: string,
    params: readonly unknown[] = []
  ): Promise<QueryResult<T>> {
    const s = normalizeSql(sql);
    this.queryLog.push(s);
    const out = this.execute(s, params);
    return {
      rows: structuredClone(out.rows) as T[],
      rowCount: out.rowCount,
    };
  }

  private execute(
    s: string,
    params: readonly unknown[]
  ): { rows: unknown[]; rowCount: number } {
    const nowDate = this.nowFn();
    const nowMs = nowDate.getTime();
    const now = nowDate.toISOString();

    // SELECT 1
    if (s === "SELECT 1") {
      return { rows: [{ "?column?": 1 }], rowCount: 1 };
    }

    // Transaction-scoped advisory lock & table lock no-ops in single-threaded in-memory DB
    if (
      s.startsWith("LOCK TABLE ") ||
      s.startsWith("SELECT pg_advisory_xact_lock(")
    ) {
      return { rows: [], rowCount: 0 };
    }

    // Joined client auth lookup: users u LEFT JOIN devices d (device columns prefixed d_)
    if (
      s.startsWith("SELECT u.id, u.username") &&
      s.includes("FROM users u LEFT JOIN devices d ON d.id = $2 AND d.user_id = u.id WHERE u.id = $1")
    ) {
      const [userId, deviceId] = params as [string, string];
      const user = this.state.users.find((u) => u.id === userId);
      if (!user) return { rows: [], rowCount: 0 };
      const dev = this.state.devices.find(
        (d) => d.id === deviceId && d.user_id === userId
      );
      const row: Record<string, unknown> = { ...user, d_id: null };
      if (dev) {
        for (const [k, v] of Object.entries(dev)) {
          row[`d_${k}`] = v;
        }
      }
      return { rows: [row], rowCount: 1 };
    }

    // Batched unnest inserts (insertUserNodes / insertUserSubscriptions)
    if (
      s.startsWith("INSERT INTO user_nodes (user_id, node_id, is_default, granted_by) SELECT $1::uuid, n, n = $3::text, $4::uuid FROM unnest($2::text[]) AS n")
    ) {
      const [userId, nodeIds, defaultNodeId, grantedBy] = params as [
        string,
        string[],
        string,
        string | null,
      ];
      let inserted = 0;
      for (const nodeId of nodeIds) {
        if (this.state.userNodes.some((un) => un.user_id === userId && un.node_id === nodeId)) {
          continue;
        }
        this.state.userNodes.push({
          user_id: userId,
          node_id: nodeId,
          is_default: nodeId === defaultNodeId,
          granted_at: now,
          granted_by: grantedBy,
        });
        inserted += 1;
      }
      return { rows: [], rowCount: inserted };
    }

    if (
      s.startsWith("INSERT INTO user_subscriptions (user_id, subscription_id) SELECT u, s FROM unnest($1::uuid[], $2::text[]) AS t(u, s)")
    ) {
      const [userIds, subIds] = params as [string[], string[]];
      let inserted = 0;
      userIds.forEach((userId, i) => {
        const subId = subIds[i]!;
        if (
          this.state.userSubscriptions.some(
            (us) => us.user_id === userId && us.subscription_id === subId
          )
        ) {
          return;
        }
        this.state.userSubscriptions.push({
          user_id: userId,
          subscription_id: subId,
          assigned_at: now,
        });
        inserted += 1;
      });
      return { rows: [], rowCount: inserted };
    }

    // ---- IDEMPOTENT EXTENDED SCHEMA CHECK & DDL ----
    if (
      s.startsWith(
        "SELECT to_regclass('traffic_usage_monthly') IS NOT NULL AS has_traffic_usage_monthly"
      )
    ) {
      const ready = this.extendedSchemaReady;
      return {
        rows: [
          {
            has_traffic_usage_monthly: ready,
            has_subscriptions: ready,
            has_user_subscriptions: ready,
            has_app_releases: ready,
            has_app_settings: ready,
            has_subscriptions_source_url_idx: ready,
            has_users_avatar_id: ready,
            has_nodes_monthly_quota_bytes: ready,
          },
        ],
        rowCount: 1,
      };
    }

    if (s.startsWith("ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_id")) {
      for (const u of this.state.users) {
        if (u.avatar_id === undefined) {
          u.avatar_id = "";
        }
      }
      return { rows: [], rowCount: 0 };
    }

    if (
      s.startsWith(
        "ALTER TABLE nodes ADD COLUMN IF NOT EXISTS monthly_quota_bytes"
      )
    ) {
      for (const n of this.state.nodes) {
        if (n.monthly_quota_bytes === undefined) {
          n.monthly_quota_bytes = DEFAULT_NODE_MONTHLY_QUOTA_BYTES;
        }
      }
      return { rows: [], rowCount: 0 };
    }

    if (
      s.startsWith("CREATE TABLE IF NOT EXISTS traffic_usage_monthly") ||
      s.startsWith("CREATE TABLE IF NOT EXISTS subscriptions") ||
      s.startsWith("CREATE TABLE IF NOT EXISTS user_subscriptions") ||
      s.startsWith("CREATE TABLE IF NOT EXISTS app_releases") ||
      s.startsWith("CREATE TABLE IF NOT EXISTS app_settings")
    ) {
      if (this.failNextCreateTableWithUnique) {
        this.failNextCreateTableWithUnique = false;
        throw uniqueError("pg_type_typname_nsp_index");
      }
      if (s.startsWith("CREATE TABLE IF NOT EXISTS app_settings")) {
        this.extendedSchemaReady = true;
      }
      return { rows: [], rowCount: 0 };
    }

    if (
      s.startsWith("CREATE INDEX IF NOT EXISTS idx_traffic_monthly_") ||
      s.startsWith("CREATE INDEX IF NOT EXISTS idx_user_subscriptions_") ||
      s.startsWith("CREATE INDEX IF NOT EXISTS idx_app_releases_") ||
      s.startsWith("CREATE INDEX IF NOT EXISTS idx_subscriptions_")
    ) {
      return { rows: [], rowCount: 0 };
    }

    // ---- APP_SETTINGS TABLE ----
    if (s === "SELECT key, value_json, updated_by, updated_at FROM app_settings WHERE key = $1") {
      const key = String(params[0]);
      const found = this.state.appSettings.filter((r) => r.key === key);
      return { rows: found, rowCount: found.length };
    }

    if (s.startsWith("INSERT INTO app_settings (key, value_json, updated_by, updated_at) VALUES ($1, $2, $3, NOW()) ON CONFLICT (key) DO UPDATE")) {
      const key = String(params[0]);
      const valueJson = String(params[1]);
      const updatedBy = String(params[2]);
      let existing = this.state.appSettings.find((r) => r.key === key);
      if (existing) {
        existing.value_json = valueJson;
        existing.updated_by = updatedBy;
        existing.updated_at = now;
      } else {
        existing = {
          key,
          value_json: valueJson,
          updated_by: updatedBy,
          updated_at: now,
        };
        this.state.appSettings.push(existing);
      }
      return { rows: [existing], rowCount: 1 };
    }

    // ---- ADMINS TABLE ----
    if (s === "SELECT COUNT(*)::INT AS cnt FROM admins") {
      return { rows: [{ cnt: this.state.admins.length }], rowCount: 1 };
    }

    if (
      s.startsWith("SELECT id, username, email, role, status, password_hash") &&
      s.includes("FROM admins WHERE id = $1")
    ) {
      const id = String(params[0]);
      const found = this.state.admins.filter((a) => a.id === id);
      return { rows: found, rowCount: found.length };
    }

    if (
      s.includes(
        "FROM admins WHERE LOWER(username) = LOWER($1) OR LOWER(email) = LOWER($1)"
      )
    ) {
      const needle = String(params[0]).toLowerCase();
      const found = this.state.admins.find(
        (a) =>
          a.username.toLowerCase() === needle ||
          a.email.toLowerCase() === needle
      );
      return { rows: found ? [found] : [], rowCount: found ? 1 : 0 };
    }

    if (
      s.startsWith("SELECT id, username, email, role, status, password_hash") &&
      s.endsWith("FROM admins ORDER BY created_at ASC")
    ) {
      const rows = [...this.state.admins].sort((a, b) =>
        String(a.created_at).localeCompare(String(b.created_at))
      );
      return { rows, rowCount: rows.length };
    }

    if (
      s === "SELECT id FROM admins WHERE status = 'active' ORDER BY id ASC FOR UPDATE"
    ) {
      const rows = this.state.admins
        .filter((a) => a.status === "active")
        .sort((a, b) => a.id.localeCompare(b.id))
        .map((a) => ({ id: a.id }));
      return { rows, rowCount: rows.length };
    }

    if (s === "SELECT id, username, status FROM admins WHERE id = $1 FOR UPDATE") {
      const id = String(params[0]);
      const found = this.state.admins
        .filter((a) => a.id === id)
        .map((a) => ({ id: a.id, username: a.username, status: a.status }));
      return { rows: found, rowCount: found.length };
    }

    if (
      s.startsWith(
        "INSERT INTO admins (username, email, role, status, password_hash)"
      )
    ) {
      if (s.includes("VALUES ($1, $2, '管理员', 'active', $3)")) {
        const [username, email, passwordHash] = params as [string, string, string];
        this.assertAdminUnique(username, email);
        const row: AdminRow = {
          id: randomUUID(),
          username,
          email,
          role: "管理员",
          status: "active",
          password_hash: passwordHash,
          failed_login_attempts: 0,
          locked_until: null,
          last_login_at: null,
          created_at: now,
          updated_at: now,
        };
        this.state.admins.push(row);
        return { rows: [row], rowCount: 1 };
      }
      const [username, email, role, passwordHash] = params as [
        string,
        string,
        string,
        string,
      ];
      this.assertAdminUnique(username, email);
      const row: AdminRow = {
        id: randomUUID(),
        username,
        email,
        role,
        status: "active",
        password_hash: passwordHash,
        failed_login_attempts: 0,
        locked_until: null,
        last_login_at: null,
        created_at: now,
        updated_at: now,
      };
      this.state.admins.push(row);
      return { rows: [row], rowCount: 1 };
    }

    if (
      s.startsWith("UPDATE admins SET failed_login_attempts = CASE") &&
      s.includes("RETURNING failed_login_attempts, locked_until")
    ) {
      const [id, maxAttempts, lockoutUntilIso, nowIso] = params as [
        string,
        number,
        string,
        string,
      ];
      const adm = this.state.admins.find((a) => a.id === id);
      if (!adm) return { rows: [], rowCount: 0 };
      const nowT = Date.parse(nowIso);
      const prevLockedMs = adm.locked_until
        ? Date.parse(String(adm.locked_until))
        : Number.NaN;
      const nextAttempts =
        Number.isFinite(prevLockedMs) && prevLockedMs <= nowT
          ? 1
          : Number(adm.failed_login_attempts) + 1;
      adm.failed_login_attempts = nextAttempts;
      adm.locked_until = nextAttempts >= maxAttempts ? lockoutUntilIso : null;
      adm.updated_at = now;
      return {
        rows: [
          {
            failed_login_attempts: adm.failed_login_attempts,
            locked_until: adm.locked_until,
          },
        ],
        rowCount: 1,
      };
    }

    if (
      s ===
      "UPDATE admins SET failed_login_attempts = $2, locked_until = $3, updated_at = NOW() WHERE id = $1"
    ) {
      const [id, attempts, lockedUntil] = params as [string, number, string | null];
      const adm = this.state.admins.find((a) => a.id === id);
      if (!adm) return { rows: [], rowCount: 0 };
      adm.failed_login_attempts = attempts;
      adm.locked_until = lockedUntil;
      adm.updated_at = now;
      return { rows: [], rowCount: 1 };
    }

    if (
      s.startsWith(
        "UPDATE admins SET failed_login_attempts = 0, locked_until = NULL, last_login_at = NOW(), updated_at = NOW() WHERE id = $1"
      )
    ) {
      const adm = this.state.admins.find((a) => a.id === String(params[0]));
      if (!adm) return { rows: [], rowCount: 0 };
      adm.failed_login_attempts = 0;
      adm.locked_until = null;
      adm.last_login_at = now;
      adm.updated_at = now;
      return { rows: [adm], rowCount: 1 };
    }

    if (
      s.startsWith(
        "UPDATE admins SET username = $2, email = $3, role = $4, status = $5, password_hash = $6"
      )
    ) {
      const [
        id,
        username,
        email,
        role,
        status,
        passwordHash,
        failedAttempts,
        lockedUntil,
      ] = params as [
        string,
        string,
        string,
        string,
        "active" | "disabled",
        string,
        number,
        string | null,
      ];
      this.assertAdminUnique(username, email, id);
      const adm = this.state.admins.find((a) => a.id === id);
      if (!adm) return { rows: [], rowCount: 0 };
      adm.username = username;
      adm.email = email;
      adm.role = role;
      adm.status = status;
      adm.password_hash = passwordHash;
      adm.failed_login_attempts = failedAttempts;
      adm.locked_until = lockedUntil;
      adm.updated_at = now;
      return { rows: [adm], rowCount: 1 };
    }

    if (s === "DELETE FROM admins WHERE id = $1 RETURNING username") {
      const id = String(params[0]);
      const idx = this.state.admins.findIndex((a) => a.id === id);
      if (idx === -1) return { rows: [], rowCount: 0 };
      const [removed] = this.state.admins.splice(idx, 1);
      this.state.adminSessions = this.state.adminSessions.filter(
        (sess) => sess.admin_id !== id
      );
      for (const un of this.state.userNodes) {
        if (un.granted_by === id) {
          un.granted_by = null;
        }
      }
      return { rows: [{ username: removed!.username }], rowCount: 1 };
    }

    // ---- ADMIN_SESSIONS TABLE ----
    if (
      s.startsWith(
        "INSERT INTO admin_sessions (admin_id, token_hash, user_agent, ip_address, expires_at)"
      )
    ) {
      const [adminId, tokenHash, userAgent, ipAddress, expiresAt] = params as [
        string,
        string,
        string,
        string,
        string,
      ];
      if (this.state.adminSessions.some((sess) => sess.token_hash === tokenHash)) {
        throw uniqueError("admin_sessions_token_hash_key");
      }
      const row: AdminSessionRow = {
        id: randomUUID(),
        admin_id: adminId,
        token_hash: tokenHash,
        user_agent: userAgent,
        ip_address: ipAddress,
        expires_at: expiresAt,
        last_seen_at: now,
        revoked_at: null,
        created_at: now,
      };
      this.state.adminSessions.push(row);
      return { rows: [row], rowCount: 1 };
    }

    if (
      s ===
      "DELETE FROM admin_sessions WHERE expires_at < NOW() - INTERVAL '7 days'"
    ) {
      const cutoff = nowMs - 7 * 24 * 60 * 60 * 1000;
      const before = this.state.adminSessions.length;
      this.state.adminSessions = this.state.adminSessions.filter(
        (sess) => new Date(sess.expires_at).getTime() >= cutoff
      );
      return { rows: [], rowCount: before - this.state.adminSessions.length };
    }

    if (
      s.includes("FROM admin_sessions s JOIN admins a ON a.id = s.admin_id") &&
      s.includes("WHERE s.token_hash = $1")
    ) {
      const tokenHash = String(params[0]);
      const sess = this.state.adminSessions.find(
        (item) => item.token_hash === tokenHash
      );
      if (!sess) return { rows: [], rowCount: 0 };
      const adm = this.state.admins.find((a) => a.id === sess.admin_id);
      if (!adm) return { rows: [], rowCount: 0 };
      return {
        rows: [
          {
            session_id: sess.id,
            session_expires_at: sess.expires_at,
            session_last_seen_at: sess.last_seen_at,
            session_revoked_at: sess.revoked_at,
            session_created_at: sess.created_at,
            ...adm,
          },
        ],
        rowCount: 1,
      };
    }

    if (
      s.includes("FROM admin_sessions s JOIN admins a ON a.id = s.admin_id") &&
      s.includes("WHERE s.revoked_at IS NULL AND s.expires_at > NOW()")
    ) {
      const rows = this.state.adminSessions
        .filter(
          (sess) =>
            sess.revoked_at === null &&
            new Date(sess.expires_at).getTime() > nowMs
        )
        .map((sess) => {
          const adm = this.state.admins.find((a) => a.id === sess.admin_id);
          return adm
            ? {
                id: sess.id,
                admin_id: sess.admin_id,
                user_agent: sess.user_agent,
                ip_address: sess.ip_address,
                expires_at: sess.expires_at,
                last_seen_at: sess.last_seen_at,
                created_at: sess.created_at,
                admin_username: adm.username,
                admin_email: adm.email,
              }
            : null;
        })
        .filter((x): x is NonNullable<typeof x> => x !== null)
        .sort(
          (a, b) =>
            String(b.last_seen_at).localeCompare(String(a.last_seen_at)) ||
            String(b.created_at).localeCompare(String(a.created_at))
        );
      return { rows, rowCount: rows.length };
    }

    if (
      s ===
      "SELECT COUNT(*)::INT AS cnt FROM admin_sessions WHERE revoked_at IS NULL AND expires_at > NOW()"
    ) {
      const cnt = this.state.adminSessions.filter(
        (sess) =>
          sess.revoked_at === null &&
          new Date(sess.expires_at).getTime() > nowMs
      ).length;
      return { rows: [{ cnt }], rowCount: 1 };
    }

    if (
      s ===
      "UPDATE admin_sessions SET last_seen_at = NOW(), expires_at = $2 WHERE id = $1"
    ) {
      const [id, expiresAt] = params as [string, string];
      const sess = this.state.adminSessions.find((item) => item.id === id);
      if (!sess) return { rows: [], rowCount: 0 };
      sess.last_seen_at = now;
      sess.expires_at = expiresAt;
      return { rows: [], rowCount: 1 };
    }

    if (s === "UPDATE admin_sessions SET last_seen_at = NOW() WHERE id = $1") {
      const id = String(params[0]);
      const sess = this.state.adminSessions.find((item) => item.id === id);
      if (!sess) return { rows: [], rowCount: 0 };
      sess.last_seen_at = now;
      return { rows: [], rowCount: 1 };
    }

    if (
      s ===
      "UPDATE admin_sessions SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL"
    ) {
      const id = String(params[0]);
      const sess = this.state.adminSessions.find(
        (item) => item.id === id && item.revoked_at === null
      );
      if (!sess) return { rows: [], rowCount: 0 };
      sess.revoked_at = now;
      return { rows: [], rowCount: 1 };
    }

    if (
      s ===
      "UPDATE admin_sessions SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL RETURNING id, admin_id"
    ) {
      const id = String(params[0]);
      const sess = this.state.adminSessions.find(
        (item) => item.id === id && item.revoked_at === null
      );
      if (!sess) return { rows: [], rowCount: 0 };
      sess.revoked_at = now;
      return { rows: [{ id: sess.id, admin_id: sess.admin_id }], rowCount: 1 };
    }

    if (
      s ===
      "UPDATE admin_sessions SET revoked_at = NOW() WHERE admin_id = $1 AND revoked_at IS NULL"
    ) {
      const adminId = String(params[0]);
      let count = 0;
      for (const sess of this.state.adminSessions) {
        if (sess.admin_id === adminId && sess.revoked_at === null) {
          sess.revoked_at = now;
          count += 1;
        }
      }
      return { rows: [], rowCount: count };
    }

    // ---- APP_CACHE TABLE ----
    if (s.includes("app_cache")) {
      if (this.failAppCache) {
        throw new Error("simulated app_cache failure");
      }

      if (
        s ===
        "SELECT payload FROM app_cache WHERE cache_key = $1 AND expires_at > NOW()"
      ) {
        const key = String(params[0]);
        const entry = this.state.appCache.find(
          (item) =>
            item.cache_key === key &&
            new Date(item.expires_at).getTime() > nowMs
        );
        return {
          rows: entry ? [{ payload: entry.payload }] : [],
          rowCount: entry ? 1 : 0,
        };
      }

      if (
        s.startsWith(
          "INSERT INTO app_cache (cache_key, namespace, payload, expires_at, updated_at)"
        )
      ) {
        const [cacheKey, namespace, payloadJson, ttlSeconds] = params as [
          string,
          string,
          string,
          number,
        ];
        const expiresAt = new Date(
          nowMs + Number(ttlSeconds) * 1000
        ).toISOString();
        const parsedPayload: unknown = JSON.parse(payloadJson);
        const existing = this.state.appCache.find(
          (item) => item.cache_key === cacheKey
        );
        if (existing) {
          existing.namespace = namespace;
          existing.payload = parsedPayload;
          existing.expires_at = expiresAt;
          existing.updated_at = now;
        } else {
          this.state.appCache.push({
            cache_key: cacheKey,
            namespace,
            payload: parsedPayload,
            expires_at: expiresAt,
            updated_at: now,
          });
        }
        return { rows: [], rowCount: 1 };
      }

      if (
        s ===
        "DELETE FROM app_cache WHERE cache_key = $1 AND namespace = $2 AND expires_at > NOW() RETURNING payload"
      ) {
        const [key, ns] = params as [string, string];
        const idx = this.state.appCache.findIndex(
          (item) =>
            item.cache_key === key &&
            item.namespace === ns &&
            new Date(item.expires_at).getTime() > nowMs
        );
        if (idx === -1) return { rows: [], rowCount: 0 };
        const [removed] = this.state.appCache.splice(idx, 1);
        return { rows: [{ payload: removed!.payload }], rowCount: 1 };
      }

      if (s === "DELETE FROM app_cache WHERE cache_key = $1") {
        const key = String(params[0]);
        const before = this.state.appCache.length;
        this.state.appCache = this.state.appCache.filter(
          (item) => item.cache_key !== key
        );
        return { rows: [], rowCount: before - this.state.appCache.length };
      }

      if (s === "DELETE FROM app_cache WHERE namespace = ANY($1::text[])") {
        const namespaces = new Set(params[0] as string[]);
        const before = this.state.appCache.length;
        this.state.appCache = this.state.appCache.filter(
          (item) => !namespaces.has(item.namespace)
        );
        return { rows: [], rowCount: before - this.state.appCache.length };
      }

      if (s === "DELETE FROM app_cache WHERE namespace = $1") {
        const ns = String(params[0]);
        const before = this.state.appCache.length;
        this.state.appCache = this.state.appCache.filter(
          (item) => item.namespace !== ns
        );
        return { rows: [], rowCount: before - this.state.appCache.length };
      }

      if (s === "DELETE FROM app_cache WHERE namespace <> $1") {
        const excludedNs = String(params[0]);
        const before = this.state.appCache.length;
        this.state.appCache = this.state.appCache.filter(
          (item) => item.namespace === excludedNs
        );
        return { rows: [], rowCount: before - this.state.appCache.length };
      }

      if (s === "DELETE FROM app_cache") {
        const before = this.state.appCache.length;
        this.state.appCache = [];
        return { rows: [], rowCount: before };
      }

      if (s === "DELETE FROM app_cache WHERE expires_at <= NOW()") {
        const before = this.state.appCache.length;
        this.state.appCache = this.state.appCache.filter(
          (item) => new Date(item.expires_at).getTime() > nowMs
        );
        return { rows: [], rowCount: before - this.state.appCache.length };
      }

      if (
        s.startsWith("SELECT namespace, COUNT(*)::INT AS total") &&
        s.includes("FROM app_cache GROUP BY namespace ORDER BY namespace ASC")
      ) {
        const map = new Map<
          string,
          { namespace: string; total: number; active: number; expired: number }
        >();
        for (const item of this.state.appCache) {
          const stat = map.get(item.namespace) ?? {
            namespace: item.namespace,
            total: 0,
            active: 0,
            expired: 0,
          };
          stat.total += 1;
          if (new Date(item.expires_at).getTime() > nowMs) {
            stat.active += 1;
          } else {
            stat.expired += 1;
          }
          map.set(item.namespace, stat);
        }
        const rows = [...map.values()].sort((a, b) =>
          a.namespace.localeCompare(b.namespace)
        );
        return { rows, rowCount: rows.length };
      }
    }

    // ---- USERS TABLE ----
    // COUNT(*) FROM users
    if (s === "SELECT COUNT(*)::INT AS cnt FROM users") {
      return { rows: [{ cnt: this.state.users.length }], rowCount: 1 };
    }

    // SELECT user by id (with or without FOR UPDATE)
    if (
      s.startsWith("SELECT id, username, email, role, is_admin, status, password_hash") &&
      s.includes("FROM users WHERE id = $1")
    ) {
      const id = String(params[0]);
      const found = this.state.users.filter((u) => u.id === id);
      return { rows: found, rowCount: found.length };
    }

    // SELECT id FROM users WHERE id = $1 FOR UPDATE
    if (s === "SELECT id FROM users WHERE id = $1 FOR UPDATE") {
      const id = String(params[0]);
      const found = this.state.users
        .filter((u) => u.id === id)
        .map((u) => ({ id: u.id }));
      return { rows: found, rowCount: found.length };
    }

    // SELECT user by identifier
    if (
      s.includes("FROM users WHERE LOWER(username) = LOWER($1) OR LOWER(email) = LOWER($1)")
    ) {
      const needle = String(params[0]).toLowerCase();
      const found = this.state.users.find(
        (u) =>
          u.username.toLowerCase() === needle ||
          u.email.toLowerCase() === needle
      );
      return { rows: found ? [found] : [], rowCount: found ? 1 : 0 };
    }

    // SELECT all users ordered
    if (
      s.startsWith("SELECT id, username, email, role, is_admin, status, password_hash") &&
      (s.endsWith("FROM users ORDER BY is_admin DESC, created_at ASC") ||
        s.endsWith("FROM users ORDER BY created_at ASC"))
    ) {
      const rows = [...this.state.users].sort((a, b) =>
        String(a.created_at).localeCompare(String(b.created_at))
      );
      return { rows, rowCount: rows.length };
    }

    // INSERT INTO users (bootstrap-init)
    if (
      s.startsWith(
        "INSERT INTO users (username, email, role, is_admin, status, password_hash, max_devices)"
      )
    ) {
      const [username, email, passwordHash] = params as [string, string, string];
      this.assertUserUnique(username, email);
      const row: UserRow = {
        id: randomUUID(),
        username,
        email,
        role: "管理员",
        is_admin: true,
        status: "active",
        password_hash: passwordHash,
        max_devices: 10,
        expires_at: null,
        sync_version: 1,
        failed_login_attempts: 0,
        locked_until: null,
        avatar_id: "",
        created_at: now,
        updated_at: now,
      };
      this.state.users.push(row);
      return { rows: [row], rowCount: 1 };
    }

    // INSERT INTO users (admin create account)
    if (
      s.startsWith(
        "INSERT INTO users (username, email, role, is_admin, status, password_hash, max_devices, expires_at"
      )
    ) {
      const [
        username,
        email,
        role,
        isAdmin,
        pwHash,
        maxDevices,
        expiresAt,
        avatarId,
      ] = params as [
        string,
        string,
        string,
        boolean,
        string,
        number,
        string | null,
        string | undefined,
      ];
      this.assertUserUnique(username, email);
      const row: UserRow = {
        id: randomUUID(),
        username,
        email,
        role,
        is_admin: isAdmin,
        status: "active",
        password_hash: pwHash,
        max_devices: maxDevices,
        expires_at: expiresAt,
        sync_version: 1,
        failed_login_attempts: 0,
        locked_until: null,
        avatar_id: avatarId ?? "",
        created_at: now,
        updated_at: now,
      };
      this.state.users.push(row);
      return { rows: [row], rowCount: 1 };
    }

    // UPDATE users profile (client self-service)
    if (
      s.startsWith(
        "UPDATE users SET username = $2, avatar_id = $3, updated_at = NOW() WHERE id = $1"
      )
    ) {
      const [id, username, avatarId] = params as [string, string, string];
      const user = this.state.users.find((u) => u.id === id);
      if (!user) return { rows: [], rowCount: 0 };
      this.assertUserUnique(username, user.email, id);
      user.username = username;
      user.avatar_id = avatarId;
      user.updated_at = now;
      return { rows: [user], rowCount: 1 };
    }

    // UPDATE users password (client self-service)
    if (
      s ===
      "UPDATE users SET password_hash = $2, failed_login_attempts = 0, locked_until = NULL, updated_at = NOW() WHERE id = $1"
    ) {
      const [id, passwordHash] = params as [string, string];
      const user = this.state.users.find((u) => u.id === id);
      if (!user) return { rows: [], rowCount: 0 };
      user.password_hash = passwordHash;
      user.failed_login_attempts = 0;
      user.locked_until = null;
      user.updated_at = now;
      return { rows: [], rowCount: 1 };
    }

    // Atomic UPDATE users failed_login_attempts / locked_until
    if (
      s.startsWith("UPDATE users SET failed_login_attempts = CASE") &&
      s.includes("RETURNING failed_login_attempts, locked_until")
    ) {
      const [id, maxAttempts, lockoutUntilIso, nowIso] = params as [
        string,
        number,
        string,
        string,
      ];
      const user = this.state.users.find((u) => u.id === id);
      if (!user) return { rows: [], rowCount: 0 };
      const nowT = Date.parse(nowIso);
      const prevLockedMs = user.locked_until
        ? Date.parse(String(user.locked_until))
        : Number.NaN;
      const nextAttempts =
        Number.isFinite(prevLockedMs) && prevLockedMs <= nowT
          ? 1
          : Number(user.failed_login_attempts) + 1;
      user.failed_login_attempts = nextAttempts;
      user.locked_until = nextAttempts >= maxAttempts ? lockoutUntilIso : null;
      user.updated_at = now;
      return {
        rows: [
          {
            failed_login_attempts: user.failed_login_attempts,
            locked_until: user.locked_until,
          },
        ],
        rowCount: 1,
      };
    }

    // UPDATE users failed_login_attempts / locked_until
    if (
      s ===
      "UPDATE users SET failed_login_attempts = $2, locked_until = $3, updated_at = NOW() WHERE id = $1"
    ) {
      const [id, attempts, lockedUntil] = params as [
        string,
        number,
        string | null,
      ];
      const user = this.state.users.find((u) => u.id === id);
      if (!user) return { rows: [], rowCount: 0 };
      user.failed_login_attempts = attempts;
      user.locked_until = lockedUntil;
      user.updated_at = now;
      return { rows: [], rowCount: 1 };
    }

    // Reset login failures
    if (
      s ===
      "UPDATE users SET failed_login_attempts = 0, locked_until = NULL, updated_at = NOW() WHERE id = $1"
    ) {
      const user = this.state.users.find((u) => u.id === String(params[0]));
      if (!user) return { rows: [], rowCount: 0 };
      user.failed_login_attempts = 0;
      user.locked_until = null;
      user.updated_at = now;
      return { rows: [], rowCount: 1 };
    }

    // Full UPDATE users
    if (
      s.startsWith(
        "UPDATE users SET username = $2, email = $3, role = $4, is_admin = $5, status = $6"
      )
    ) {
      const [
        id,
        username,
        email,
        role,
        isAdmin,
        status,
        passwordHash,
        maxDevices,
        expiresAt,
        syncVersion,
        failedAttempts,
        lockedUntil,
        avatarId,
      ] = params as [
        string,
        string,
        string,
        string,
        boolean,
        "active" | "disabled",
        string,
        number,
        string | null,
        number,
        number,
        string | null,
        string | undefined,
      ];
      this.assertUserUnique(username, email, id);
      const user = this.state.users.find((u) => u.id === id);
      if (!user) return { rows: [], rowCount: 0 };
      user.username = username;
      user.email = email;
      user.role = role;
      user.is_admin = isAdmin;
      user.status = status;
      user.password_hash = passwordHash;
      user.max_devices = maxDevices;
      user.expires_at = expiresAt;
      user.sync_version = syncVersion;
      user.failed_login_attempts = failedAttempts;
      user.locked_until = lockedUntil;
      if (avatarId !== undefined) {
        user.avatar_id = avatarId;
      }
      user.updated_at = now;
      return { rows: [user], rowCount: 1 };
    }

    // Bulk update max_devices for all existing users
    if (
      s ===
      "UPDATE users SET max_devices = $1, sync_version = sync_version + 1, updated_at = NOW() WHERE max_devices <> $1"
    ) {
      const nextMax = Number(params[0]);
      let affected = 0;
      for (const u of this.state.users) {
        if (Number(u.max_devices) !== nextMax) {
          u.max_devices = nextMax;
          u.sync_version += 1;
          u.updated_at = now;
          affected += 1;
        }
      }
      return { rows: [], rowCount: affected };
    }

    // Bump sync_version for single user
    if (
      s ===
      "UPDATE users SET sync_version = sync_version + 1, updated_at = NOW() WHERE id = $1 RETURNING sync_version"
    ) {
      const user = this.state.users.find((u) => u.id === String(params[0]));
      if (!user) return { rows: [], rowCount: 0 };
      user.sync_version += 1;
      user.updated_at = now;
      return { rows: [{ sync_version: user.sync_version }], rowCount: 1 };
    }

    // SELECT id FROM users WHERE id = ANY($1::uuid[])
    if (s === "SELECT id FROM users WHERE id = ANY($1::uuid[])") {
      const ids = new Set(params[0] as string[]);
      const rows = this.state.users
        .filter((u) => ids.has(u.id))
        .map((u) => ({ id: u.id }));
      return { rows, rowCount: rows.length };
    }

    // Bump sync_version for multiple users
    if (
      s ===
      "UPDATE users SET sync_version = sync_version + 1, updated_at = NOW() WHERE id = ANY($1::uuid[])"
    ) {
      const ids = new Set(params[0] as string[]);
      let count = 0;
      for (const u of this.state.users) {
        if (ids.has(u.id)) {
          u.sync_version += 1;
          u.updated_at = now;
          count += 1;
        }
      }
      return { rows: [], rowCount: count };
    }

    // Bump sync_version for users assigned to node
    if (
      s ===
      "UPDATE users SET sync_version = sync_version + 1, updated_at = NOW() WHERE id IN (SELECT user_id FROM user_nodes WHERE node_id = $1)"
    ) {
      const nodeId = String(params[0]);
      const affected = new Set(
        this.state.userNodes
          .filter((un) => un.node_id === nodeId)
          .map((un) => un.user_id)
      );
      let count = 0;
      for (const u of this.state.users) {
        if (affected.has(u.id)) {
          u.sync_version += 1;
          u.updated_at = now;
          count += 1;
        }
      }
      return { rows: [], rowCount: count };
    }

    // DELETE FROM users WHERE id = $1 RETURNING username
    if (s === "DELETE FROM users WHERE id = $1 RETURNING username") {
      const id = String(params[0]);
      const idx = this.state.users.findIndex((u) => u.id === id);
      if (idx === -1) return { rows: [], rowCount: 0 };
      const [removed] = this.state.users.splice(idx, 1);
      this.state.userNodes = this.state.userNodes.filter(
        (un) => un.user_id !== id
      );
      this.state.userSubscriptions = this.state.userSubscriptions.filter(
        (us) => us.user_id !== id
      );
      this.state.devices = this.state.devices.filter((d) => d.user_id !== id);
      this.state.trafficUsageMonthly = this.state.trafficUsageMonthly.filter(
        (t) => t.user_id !== id
      );
      for (const log of this.state.auditLogs) {
        if (log.actor_user_id === id) {
          log.actor_user_id = null;
        }
      }
      return { rows: [{ username: removed!.username }], rowCount: 1 };
    }

    // SELECT id FROM nodes WHERE id = ANY($1::text[])
    if (s === "SELECT id FROM nodes WHERE id = ANY($1::text[])") {
      const ids = new Set(params[0] as string[]);
      const rows = this.state.nodes
        .filter((n) => ids.has(n.id))
        .map((n) => ({ id: n.id }));
      return { rows, rowCount: rows.length };
    }

    // SELECT id FROM nodes WHERE id = $1
    if (s === "SELECT id FROM nodes WHERE id = $1") {
      const id = String(params[0]);
      const rows = this.state.nodes
        .filter((n) => n.id === id)
        .map((n) => ({ id: n.id }));
      return { rows, rowCount: rows.length };
    }

    // SELECT name FROM nodes WHERE id = $1 FOR UPDATE
    if (s === "SELECT name FROM nodes WHERE id = $1 FOR UPDATE") {
      const id = String(params[0]);
      const rows = this.state.nodes
        .filter((n) => n.id === id)
        .map((n) => ({ name: n.name }));
      return { rows, rowCount: rows.length };
    }

    // SELECT single node (with or without FOR UPDATE)
    if (
      s.startsWith("SELECT id, name, region_code, server_label, exit_ip") &&
      (s.includes("FROM nodes WHERE id = $1 FOR UPDATE") ||
        s.endsWith("FROM nodes WHERE id = $1"))
    ) {
      const id = String(params[0]);
      const rows = this.state.nodes.filter((n) => n.id === id);
      return { rows, rowCount: rows.length };
    }

    // SELECT single node with assigned_count
    if (
      s.includes("FROM nodes n WHERE n.id = $1") &&
      s.includes("AS assigned_count")
    ) {
      const id = String(params[0]);
      const node = this.state.nodes.find((n) => n.id === id);
      if (!node) return { rows: [], rowCount: 0 };
      const assigned = this.state.userNodes.filter(
        (un) => un.node_id === id
      ).length;
      return { rows: [{ ...node, assigned_count: assigned }], rowCount: 1 };
    }

    // SELECT all nodes with assigned_count
    if (
      s.includes("FROM nodes n LEFT JOIN") &&
      s.includes("AS assigned_count")
    ) {
      const rows = [...this.state.nodes]
        .sort(
          (a, b) => a.sort_order - b.sort_order || a.name.localeCompare(b.name)
        )
        .map((n) => {
          // Mirror SQL: ship has_wg/has_extra flags, not the config text.
          const { wireguard_config, extra_proxies_yaml, ...rest } = n;
          return {
            ...rest,
            has_wg: /\S/.test(wireguard_config ?? ""),
            has_extra: /\S/.test(extra_proxies_yaml ?? ""),
            assigned_count: this.state.userNodes.filter(
              (un) => un.node_id === n.id
            ).length,
          };
        });
      return { rows, rowCount: rows.length };
    }

    // INSERT INTO nodes ... ON CONFLICT (id) DO UPDATE (auto-enroll)
    if (
      s.startsWith("INSERT INTO nodes (") &&
      s.includes("ON CONFLICT (id) DO UPDATE")
    ) {
      const [
        id,
        name,
        regionCode,
        serverLabel,
        exitIP,
        protocols,
        wgConfig,
        endpointHost,
        endpointPort,
        sortOrder,
      ] = params as [
        string,
        string,
        string,
        string,
        string,
        string[],
        string,
        string | null,
        number | null,
        number,
      ];
      const existing = this.state.nodes.find((n) => n.id === id);
      if (existing) {
        existing.name = name;
        existing.region_code = regionCode;
        existing.server_label = serverLabel;
        existing.exit_ip = exitIP;
        existing.status = "online";
        existing.protocols = [...protocols];
        existing.wireguard_config = wgConfig;
        existing.endpoint_host = endpointHost;
        existing.endpoint_port = endpointPort;
        existing.updated_at = now;
        return { rows: [existing], rowCount: 1 };
      }
      const row: NodeRow = {
        id,
        name,
        region_code: regionCode,
        server_label: serverLabel,
        exit_ip: exitIP,
        status: "online",
        latency_ms: null,
        protocols: [...protocols],
        wireguard_config: wgConfig,
        extra_proxies_yaml: null,
        protocol_type: null,
        endpoint_host: endpointHost,
        endpoint_port: endpointPort,
        relay_json: null,
        sort_order: sortOrder,
        monthly_quota_bytes: DEFAULT_NODE_MONTHLY_QUOTA_BYTES,
        created_at: now,
        updated_at: now,
      };
      this.state.nodes.push(row);
      return { rows: [row], rowCount: 1 };
    }

    // INSERT INTO nodes
    if (s.startsWith("INSERT INTO nodes (")) {
      const [
        id,
        name,
        regionCode,
        serverLabel,
        exitIP,
        status,
        latencyMs,
        protocols,
        wgConfig,
        extraYAML,
        protocolType,
        endpointHost,
        endpointPort,
        relayJsonStr,
        sortOrder,
        monthlyQuotaBytes,
      ] = params as [
        string,
        string,
        string,
        string,
        string,
        "online" | "maintenance" | "offline",
        number | null,
        string[],
        string,
        string | null,
        string | null,
        string | null,
        number | null,
        string | null,
        number,
        number | undefined,
      ];
      if (this.state.nodes.some((n) => n.id === id)) {
        throw uniqueError("nodes_pkey");
      }
      const row: NodeRow = {
        id,
        name,
        region_code: regionCode,
        server_label: serverLabel,
        exit_ip: exitIP,
        status,
        latency_ms: latencyMs,
        protocols: [...protocols],
        wireguard_config: wgConfig,
        extra_proxies_yaml: extraYAML,
        protocol_type: protocolType,
        endpoint_host: endpointHost,
        endpoint_port: endpointPort,
        relay_json: relayJsonStr ? JSON.parse(relayJsonStr) : null,
        sort_order: sortOrder,
        monthly_quota_bytes:
          monthlyQuotaBytes ?? DEFAULT_NODE_MONTHLY_QUOTA_BYTES,
        created_at: now,
        updated_at: now,
      };
      this.state.nodes.push(row);
      return { rows: [row], rowCount: 1 };
    }

    // UPDATE nodes latency only (from probe endpoint)
    if (s.startsWith("UPDATE nodes SET latency_ms = $2")) {
      const [id, latencyMs] = params as [string, number | null];
      const node = this.state.nodes.find((n) => n.id === id);
      if (!node) return { rows: [], rowCount: 0 };
      node.latency_ms = latencyMs;
      node.updated_at = now;
      return { rows: [structuredClone(node)], rowCount: 1 };
    }

    // UPDATE nodes
    if (s.startsWith("UPDATE nodes SET name = $2")) {
      const [
        id,
        name,
        regionCode,
        serverLabel,
        exitIP,
        status,
        latencyMs,
        protocols,
        wgConfig,
        extraYAML,
        protocolType,
        endpointHost,
        endpointPort,
        relayJsonStr,
        sortOrder,
        monthlyQuotaBytes,
      ] = params as [
        string,
        string,
        string,
        string,
        string,
        "online" | "maintenance" | "offline",
        number | null,
        string[],
        string,
        string | null,
        string | null,
        string | null,
        number | null,
        string | null,
        number,
        number | undefined,
      ];
      const node = this.state.nodes.find((n) => n.id === id);
      if (!node) return { rows: [], rowCount: 0 };
      node.name = name;
      node.region_code = regionCode;
      node.server_label = serverLabel;
      node.exit_ip = exitIP;
      node.status = status;
      node.latency_ms = latencyMs;
      node.protocols = [...protocols];
      node.wireguard_config = wgConfig;
      node.extra_proxies_yaml = extraYAML;
      node.protocol_type = protocolType;
      node.endpoint_host = endpointHost;
      node.endpoint_port = endpointPort;
      node.relay_json = relayJsonStr ? JSON.parse(relayJsonStr) : null;
      node.sort_order = sortOrder;
      if (monthlyQuotaBytes !== undefined) {
        node.monthly_quota_bytes = monthlyQuotaBytes;
      }
      node.updated_at = now;
      return { rows: [node], rowCount: 1 };
    }

    // DELETE FROM nodes
    if (s === "DELETE FROM nodes WHERE id = $1") {
      const id = String(params[0]);
      const idx = this.state.nodes.findIndex((n) => n.id === id);
      if (idx === -1) return { rows: [], rowCount: 0 };
      this.state.nodes.splice(idx, 1);
      this.state.userNodes = this.state.userNodes.filter(
        (un) => un.node_id !== id
      );
      this.state.trafficUsageMonthly = this.state.trafficUsageMonthly.filter(
        (t) => t.node_id !== id
      );
      return { rows: [], rowCount: 1 };
    }

    // SELECT authorized single node for traffic report
    if (
      s ===
      "SELECT n.id, n.monthly_quota_bytes FROM user_nodes un JOIN nodes n ON n.id = un.node_id WHERE un.user_id = $1 AND un.node_id = $2"
    ) {
      const [userId, nodeId] = params as [string, string];
      const bound = this.state.userNodes.some(
        (un) => un.user_id === userId && un.node_id === nodeId
      );
      if (!bound) return { rows: [], rowCount: 0 };
      const node = this.state.nodes.find((n) => n.id === nodeId);
      if (!node) return { rows: [], rowCount: 0 };
      return {
        rows: [
          {
            id: node.id,
            monthly_quota_bytes:
              node.monthly_quota_bytes ?? DEFAULT_NODE_MONTHLY_QUOTA_BYTES,
          },
        ],
        rowCount: 1,
      };
    }

    // SELECT client sync nodes
    if (
      s.includes("FROM user_nodes un JOIN nodes n ON n.id = un.node_id") &&
      s.includes("WHERE un.user_id = $1 AND n.status <> 'offline'")
    ) {
      const userId = String(params[0]);
      const joined = this.state.userNodes
        .filter((un) => un.user_id === userId)
        .map((un) => {
          const n = this.state.nodes.find((node) => node.id === un.node_id);
          return n ? { ...n, is_default: un.is_default } : null;
        })
        .filter((x): x is NodeRow & { is_default: boolean } => x !== null && x.status !== "offline")
        .sort(
          (a, b) =>
            Number(b.is_default) - Number(a.is_default) ||
            a.sort_order - b.sort_order ||
            a.name.localeCompare(b.name)
        );
      return { rows: joined, rowCount: joined.length };
    }

    // SELECT n.wireguard_config for allocateTunnelIP
    if (
      s.includes("SELECT n.wireguard_config FROM user_nodes un JOIN nodes n")
    ) {
      const userId = String(params[0]);
      const joined = this.state.userNodes
        .filter((un) => un.user_id === userId)
        .map((un) => {
          const n = this.state.nodes.find((node) => node.id === un.node_id);
          return n && n.wireguard_config !== ""
            ? { ...n, is_default: un.is_default }
            : null;
        })
        .filter((x): x is NodeRow & { is_default: boolean } => x !== null)
        .sort(
          (a, b) =>
            Number(b.is_default) - Number(a.is_default) ||
            a.sort_order - b.sort_order ||
            a.name.localeCompare(b.name)
        );
      return {
        rows: joined[0] ? [{ wireguard_config: joined[0].wireguard_config }] : [],
        rowCount: joined[0] ? 1 : 0,
      };
    }

    // SELECT all user_nodes for bootstrap
    if (
      s ===
      "SELECT un.user_id, un.node_id, un.is_default FROM user_nodes un JOIN nodes n ON n.id = un.node_id ORDER BY un.is_default DESC, n.sort_order ASC, n.name ASC"
    ) {
      const rows = this.state.userNodes
        .map((un) => {
          const n = this.state.nodes.find((node) => node.id === un.node_id);
          return n ? { un, n } : null;
        })
        .filter((x): x is { un: UserNodeRow; n: NodeRow } => x !== null)
        .sort(
          (a, b) =>
            Number(b.un.is_default) - Number(a.un.is_default) ||
            a.n.sort_order - b.n.sort_order ||
            a.n.name.localeCompare(b.n.name)
        )
        .map(({ un }) => ({
          user_id: un.user_id,
          node_id: un.node_id,
          is_default: un.is_default,
        }));
      return { rows, rowCount: rows.length };
    }

    // SELECT user_nodes for one user
    if (
      s ===
      "SELECT un.node_id, un.is_default FROM user_nodes un JOIN nodes n ON n.id = un.node_id WHERE un.user_id = $1 ORDER BY un.is_default DESC, n.sort_order ASC, n.name ASC"
    ) {
      const userId = String(params[0]);
      const rows = this.state.userNodes
        .filter((un) => un.user_id === userId)
        .map((un) => {
          const n = this.state.nodes.find((node) => node.id === un.node_id);
          return n ? { un, n } : null;
        })
        .filter((x): x is { un: UserNodeRow; n: NodeRow } => x !== null)
        .sort(
          (a, b) =>
            Number(b.un.is_default) - Number(a.un.is_default) ||
            a.n.sort_order - b.n.sort_order ||
            a.n.name.localeCompare(b.n.name)
        )
        .map(({ un }) => ({
          node_id: un.node_id,
          is_default: un.is_default,
        }));
      return { rows, rowCount: rows.length };
    }

    // COUNT user_nodes for a node
    if (s === "SELECT COUNT(*)::INT AS cnt FROM user_nodes WHERE node_id = $1") {
      const nodeId = String(params[0]);
      const cnt = this.state.userNodes.filter(
        (un) => un.node_id === nodeId
      ).length;
      return { rows: [{ cnt }], rowCount: 1 };
    }

    // user_nodes mutations
    if (s === "DELETE FROM user_nodes WHERE user_id = $1") {
      const userId = String(params[0]);
      const before = this.state.userNodes.length;
      this.state.userNodes = this.state.userNodes.filter(
        (un) => un.user_id !== userId
      );
      return { rows: [], rowCount: before - this.state.userNodes.length };
    }

    if (s === "DELETE FROM user_nodes WHERE user_id = $1 AND node_id = $2") {
      const [userId, nodeId] = params as [string, string];
      const before = this.state.userNodes.length;
      this.state.userNodes = this.state.userNodes.filter(
        (un) => !(un.user_id === userId && un.node_id === nodeId)
      );
      return { rows: [], rowCount: before - this.state.userNodes.length };
    }

    if (s === "UPDATE user_nodes SET is_default = FALSE WHERE user_id = $1") {
      const userId = String(params[0]);
      let count = 0;
      for (const un of this.state.userNodes) {
        if (un.user_id === userId) {
          un.is_default = false;
          count += 1;
        }
      }
      return { rows: [], rowCount: count };
    }

    if (
      s ===
      "UPDATE user_nodes SET is_default = TRUE WHERE user_id = $1 AND node_id = $2"
    ) {
      const [userId, nodeId] = params as [string, string];
      const item = this.state.userNodes.find(
        (un) => un.user_id === userId && un.node_id === nodeId
      );
      if (!item) return { rows: [], rowCount: 0 };
      item.is_default = true;
      return { rows: [], rowCount: 1 };
    }

    if (
      s.startsWith(
        "INSERT INTO user_nodes (user_id, node_id, is_default, granted_by)"
      )
    ) {
      if (s.includes("VALUES ($1, $2, FALSE, $3)")) {
        const [userId, nodeId, grantedBy] = params as [
          string,
          string,
          string | null,
        ];
        const existing = this.state.userNodes.find(
          (un) => un.user_id === userId && un.node_id === nodeId
        );
        if (existing) {
          existing.granted_at = now;
          existing.granted_by = grantedBy;
        } else {
          this.state.userNodes.push({
            user_id: userId,
            node_id: nodeId,
            is_default: false,
            granted_at: now,
            granted_by: grantedBy,
          });
        }
        return { rows: [], rowCount: 1 };
      }
      const [userId, nodeId, isDefault, grantedBy] = params as [
        string,
        string,
        boolean,
        string | null,
      ];
      const existing = this.state.userNodes.find(
        (un) => un.user_id === userId && un.node_id === nodeId
      );
      if (existing) {
        existing.is_default = isDefault;
        existing.granted_at = now;
        existing.granted_by = grantedBy;
      } else {
        this.state.userNodes.push({
          user_id: userId,
          node_id: nodeId,
          is_default: isDefault,
          granted_at: now,
          granted_by: grantedBy,
        });
      }
      return { rows: [], rowCount: 1 };
    }

    // Devices queries
    if (
      s.startsWith("SELECT id, user_id, device_fingerprint") &&
      s.includes("FROM devices WHERE id = $1 AND user_id = $2")
    ) {
      const [id, userId] = params as [string, string];
      const rows = this.state.devices.filter(
        (d) => d.id === id && d.user_id === userId
      );
      return { rows, rowCount: rows.length };
    }

    if (
      s.startsWith("SELECT id, user_id, device_fingerprint") &&
      s.includes("WHERE user_id = $1 AND device_fingerprint = $2 AND revoked_at IS NULL")
    ) {
      const [userId, fp] = params as [string, string];
      const rows = this.state.devices.filter(
        (d) =>
          d.user_id === userId &&
          d.device_fingerprint === fp &&
          d.revoked_at === null
      );
      return { rows, rowCount: rows.length };
    }

    if (
      s.startsWith("SELECT id, user_id, device_fingerprint") &&
      s.includes("WHERE refresh_token_hash = $1 AND revoked_at IS NULL")
    ) {
      const hash = String(params[0]);
      const rows = this.state.devices.filter(
        (d) =>
          d.refresh_token_hash === hash &&
          d.refresh_token_hash !== "" &&
          d.revoked_at === null
      );
      return { rows, rowCount: rows.length };
    }

    if (
      s.startsWith("SELECT id, user_id, device_fingerprint") &&
      s.includes("FROM devices WHERE user_id = $1 AND revoked_at IS NULL ORDER BY")
    ) {
      const userId = String(params[0]);
      const rows = this.state.devices
        .filter((d) => d.user_id === userId && d.revoked_at === null)
        .sort(
          (a, b) =>
            String(b.last_seen_at).localeCompare(String(a.last_seen_at)) ||
            String(b.created_at).localeCompare(String(a.created_at))
        );
      return { rows, rowCount: rows.length };
    }

    if (
      s.startsWith("SELECT id, user_id, device_fingerprint") &&
      s.includes("FROM devices WHERE revoked_at IS NULL ORDER BY")
    ) {
      const rows = this.state.devices
        .filter((d) => d.revoked_at === null)
        .sort(
          (a, b) =>
            String(b.last_seen_at).localeCompare(String(a.last_seen_at)) ||
            String(b.created_at).localeCompare(String(a.created_at))
        );
      return { rows, rowCount: rows.length };
    }

    if (
      s ===
      "SELECT COUNT(*)::INT AS cnt FROM devices WHERE user_id = $1 AND revoked_at IS NULL"
    ) {
      const userId = String(params[0]);
      const cnt = this.state.devices.filter(
        (d) => d.user_id === userId && d.revoked_at === null
      ).length;
      return { rows: [{ cnt }], rowCount: 1 };
    }

    if (
      s ===
      "SELECT tunnel_ip FROM devices WHERE revoked_at IS NULL AND tunnel_ip <> ''"
    ) {
      const rows = this.state.devices
        .filter((d) => d.revoked_at === null && d.tunnel_ip !== "")
        .map((d) => ({ tunnel_ip: d.tunnel_ip }));
      return { rows, rowCount: rows.length };
    }

    if (
      s ===
      "SELECT wg_public_key FROM devices WHERE user_id = $1 AND revoked_at IS NULL AND wg_public_key <> ''"
    ) {
      const userId = String(params[0]);
      const rows = this.state.devices
        .filter(
          (d) =>
            d.user_id === userId &&
            d.revoked_at === null &&
            d.wg_public_key !== ""
        )
        .map((d) => ({ wg_public_key: d.wg_public_key }));
      return { rows, rowCount: rows.length };
    }

    if (s.startsWith("INSERT INTO devices (")) {
      const [userId, fp, devName, osVersion, tunnelIP, wgPubKey, refreshHash] =
        params as [string, string, string, string, string, string, string];
      const row: DeviceRow = {
        id: randomUUID(),
        user_id: userId,
        device_fingerprint: fp,
        device_name: devName,
        os_version: osVersion,
        tunnel_ip: tunnelIP,
        wg_public_key: wgPubKey,
        refresh_token_hash: refreshHash,
        last_seen_at: now,
        revoked_at: null,
        created_at: now,
      };
      this.state.devices.push(row);
      return { rows: [row], rowCount: 1 };
    }

    if (
      s.startsWith(
        "UPDATE devices SET device_name = $2, os_version = $3, tunnel_ip = $4"
      )
    ) {
      const [id, devName, osVersion, tunnelIP, wgPubKey, refreshHash] =
        params as [string, string, string, string, string, string];
      const dev = this.state.devices.find((d) => d.id === id);
      if (!dev) return { rows: [], rowCount: 0 };
      dev.device_name = devName;
      dev.os_version = osVersion;
      dev.tunnel_ip = tunnelIP;
      dev.wg_public_key = wgPubKey;
      dev.refresh_token_hash = refreshHash;
      dev.last_seen_at = now;
      return { rows: [dev], rowCount: 1 };
    }

    if (
      s ===
      "UPDATE devices SET refresh_token_hash = $2, last_seen_at = NOW() WHERE id = $1 RETURNING last_seen_at"
    ) {
      const [id, hash] = params as [string, string];
      const dev = this.state.devices.find((d) => d.id === id);
      if (!dev) return { rows: [], rowCount: 0 };
      dev.refresh_token_hash = hash;
      dev.last_seen_at = now;
      return { rows: [{ last_seen_at: now }], rowCount: 1 };
    }

    if (
      s ===
      "UPDATE devices SET last_seen_at = NOW() WHERE id = $1 RETURNING last_seen_at"
    ) {
      const dev = this.state.devices.find((d) => d.id === String(params[0]));
      if (!dev) return { rows: [], rowCount: 0 };
      dev.last_seen_at = now;
      return { rows: [{ last_seen_at: now }], rowCount: 1 };
    }

    if (s === "UPDATE devices SET last_seen_at = NOW() WHERE id = $1") {
      const dev = this.state.devices.find((d) => d.id === String(params[0]));
      if (!dev) return { rows: [], rowCount: 0 };
      dev.last_seen_at = now;
      return { rows: [], rowCount: 1 };
    }

    if (
      s ===
      "UPDATE devices SET revoked_at = NOW(), refresh_token_hash = '' WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL RETURNING wg_public_key"
    ) {
      const [userId, keepDeviceId] = params as [string, string];
      const affected: { wg_public_key: string }[] = [];
      for (const dev of this.state.devices) {
        if (
          dev.user_id === userId &&
          dev.id !== keepDeviceId &&
          dev.revoked_at === null
        ) {
          dev.revoked_at = now;
          dev.refresh_token_hash = "";
          affected.push({ wg_public_key: dev.wg_public_key });
        }
      }
      return { rows: affected, rowCount: affected.length };
    }

    if (
      s ===
      "UPDATE devices SET revoked_at = NOW(), refresh_token_hash = '' WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL RETURNING wg_public_key"
    ) {
      const [id, userId] = params as [string, string];
      const dev = this.state.devices.find(
        (d) => d.id === id && d.user_id === userId && d.revoked_at === null
      );
      if (!dev) return { rows: [], rowCount: 0 };
      dev.revoked_at = now;
      dev.refresh_token_hash = "";
      return { rows: [{ wg_public_key: dev.wg_public_key }], rowCount: 1 };
    }

    if (
      s ===
      "UPDATE devices SET revoked_at = NOW(), refresh_token_hash = '' WHERE user_id = $1 AND revoked_at IS NULL RETURNING wg_public_key"
    ) {
      const userId = String(params[0]);
      const affected: { wg_public_key: string }[] = [];
      for (const dev of this.state.devices) {
        if (dev.user_id === userId && dev.revoked_at === null) {
          dev.revoked_at = now;
          dev.refresh_token_hash = "";
          affected.push({ wg_public_key: dev.wg_public_key });
        }
      }
      return { rows: affected, rowCount: affected.length };
    }

    // ---- TRAFFIC_USAGE_MONTHLY TABLE ----
    if (s.includes("traffic_usage_monthly")) {
      if (
        s.startsWith(
          "INSERT INTO traffic_usage_monthly (period_month, node_id, user_id, device_id, rx_bytes, tx_bytes, updated_at)"
        )
      ) {
        const [periodMonth, nodeId, userId, deviceId, rxDelta, txDelta] =
          params as [string, string, string, string, number, number];
        const existing = this.state.trafficUsageMonthly.find(
          (row) =>
            row.period_month === periodMonth &&
            row.node_id === nodeId &&
            row.user_id === userId &&
            row.device_id === deviceId
        );
        if (existing) {
          existing.rx_bytes = Number(existing.rx_bytes) + Number(rxDelta);
          existing.tx_bytes = Number(existing.tx_bytes) + Number(txDelta);
          existing.updated_at = now;
        } else {
          this.state.trafficUsageMonthly.push({
            period_month: periodMonth,
            node_id: nodeId,
            user_id: userId,
            device_id: deviceId,
            rx_bytes: Number(rxDelta),
            tx_bytes: Number(txDelta),
            updated_at: now,
          });
        }
        return { rows: [], rowCount: 1 };
      }

      if (
        s ===
        "SELECT COALESCE(SUM(rx_bytes), 0)::BIGINT AS rx_bytes, COALESCE(SUM(tx_bytes), 0)::BIGINT AS tx_bytes FROM traffic_usage_monthly WHERE period_month = $1 AND user_id = $2"
      ) {
        const [periodMonth, userId] = params as [string, string];
        let rx = 0;
        let tx = 0;
        for (const row of this.state.trafficUsageMonthly) {
          if (row.period_month === periodMonth && row.user_id === userId) {
            rx += Number(row.rx_bytes);
            tx += Number(row.tx_bytes);
          }
        }
        return { rows: [{ rx_bytes: rx, tx_bytes: tx }], rowCount: 1 };
      }

      if (
        s ===
        "SELECT device_id, COALESCE(SUM(rx_bytes), 0)::BIGINT AS rx_bytes, COALESCE(SUM(tx_bytes), 0)::BIGINT AS tx_bytes FROM traffic_usage_monthly WHERE period_month = $1 AND user_id = $2 GROUP BY device_id"
      ) {
        const [periodMonth, userId] = params as [string, string];
        const grouped = new Map<string, { rx: number; tx: number }>();
        for (const row of this.state.trafficUsageMonthly) {
          if (row.period_month === periodMonth && row.user_id === userId) {
            const cur = grouped.get(row.device_id) ?? { rx: 0, tx: 0 };
            cur.rx += Number(row.rx_bytes);
            cur.tx += Number(row.tx_bytes);
            grouped.set(row.device_id, cur);
          }
        }
        const rows = [...grouped.entries()].map(([device_id, v]) => ({
          device_id,
          rx_bytes: v.rx,
          tx_bytes: v.tx,
        }));
        return { rows, rowCount: rows.length };
      }

      if (
        s ===
        "SELECT node_id, COALESCE(SUM(rx_bytes), 0)::BIGINT AS rx_bytes, COALESCE(SUM(tx_bytes), 0)::BIGINT AS tx_bytes FROM traffic_usage_monthly WHERE period_month = $1 AND user_id = $2 GROUP BY node_id"
      ) {
        const [periodMonth, userId] = params as [string, string];
        const grouped = new Map<string, { rx: number; tx: number }>();
        for (const row of this.state.trafficUsageMonthly) {
          if (row.period_month === periodMonth && row.user_id === userId) {
            const cur = grouped.get(row.node_id) ?? { rx: 0, tx: 0 };
            cur.rx += Number(row.rx_bytes);
            cur.tx += Number(row.tx_bytes);
            grouped.set(row.node_id, cur);
          }
        }
        const rows = [...grouped.entries()].map(([node_id, v]) => ({
          node_id,
          rx_bytes: v.rx,
          tx_bytes: v.tx,
        }));
        return { rows, rowCount: rows.length };
      }

      if (
        s ===
        "SELECT COALESCE(SUM(rx_bytes), 0)::BIGINT AS rx_bytes, COALESCE(SUM(tx_bytes), 0)::BIGINT AS tx_bytes FROM traffic_usage_monthly WHERE period_month = $1 AND node_id = $2"
      ) {
        const [periodMonth, nodeId] = params as [string, string];
        let rx = 0;
        let tx = 0;
        for (const row of this.state.trafficUsageMonthly) {
          if (row.period_month === periodMonth && row.node_id === nodeId) {
            rx += Number(row.rx_bytes);
            tx += Number(row.tx_bytes);
          }
        }
        return { rows: [{ rx_bytes: rx, tx_bytes: tx }], rowCount: 1 };
      }

      if (
        s ===
        "SELECT node_id, COALESCE(SUM(rx_bytes), 0)::BIGINT AS rx_bytes, COALESCE(SUM(tx_bytes), 0)::BIGINT AS tx_bytes FROM traffic_usage_monthly WHERE period_month = $1 AND node_id = ANY($2::text[]) GROUP BY node_id"
      ) {
        const periodMonth = String(params[0]);
        const nodeIds = new Set(params[1] as string[]);
        const grouped = new Map<string, { rx: number; tx: number }>();
        for (const row of this.state.trafficUsageMonthly) {
          if (row.period_month === periodMonth && nodeIds.has(row.node_id)) {
            const cur = grouped.get(row.node_id) ?? { rx: 0, tx: 0 };
            cur.rx += Number(row.rx_bytes);
            cur.tx += Number(row.tx_bytes);
            grouped.set(row.node_id, cur);
          }
        }
        const rows = [...grouped.entries()].map(([node_id, v]) => ({
          node_id,
          rx_bytes: v.rx,
          tx_bytes: v.tx,
        }));
        return { rows, rowCount: rows.length };
      }

      if (
        s ===
        "SELECT node_id, COALESCE(SUM(rx_bytes), 0)::BIGINT AS rx_bytes, COALESCE(SUM(tx_bytes), 0)::BIGINT AS tx_bytes FROM traffic_usage_monthly WHERE period_month = $1 GROUP BY node_id"
      ) {
        const periodMonth = String(params[0]);
        const grouped = new Map<string, { rx: number; tx: number }>();
        for (const row of this.state.trafficUsageMonthly) {
          if (row.period_month === periodMonth) {
            const cur = grouped.get(row.node_id) ?? { rx: 0, tx: 0 };
            cur.rx += Number(row.rx_bytes);
            cur.tx += Number(row.tx_bytes);
            grouped.set(row.node_id, cur);
          }
        }
        const rows = [...grouped.entries()].map(([node_id, v]) => ({
          node_id,
          rx_bytes: v.rx,
          tx_bytes: v.tx,
        }));
        return { rows, rowCount: rows.length };
      }

      if (
        s ===
        "SELECT node_id, user_id, device_id, rx_bytes, tx_bytes FROM traffic_usage_monthly WHERE period_month = $1"
      ) {
        const periodMonth = String(params[0]);
        const rows = this.state.trafficUsageMonthly
          .filter((row) => row.period_month === periodMonth)
          .map((row) => ({
            node_id: row.node_id,
            user_id: row.user_id,
            device_id: row.device_id,
            rx_bytes: row.rx_bytes,
            tx_bytes: row.tx_bytes,
          }));
        return { rows, rowCount: rows.length };
      }
    }

    // ---- SUBSCRIPTIONS & USER_SUBSCRIPTIONS ----
    if (
      s.startsWith(
        "SELECT id, name, source_type, source_url, proxy_count, group_count, rule_count"
      ) &&
      s.endsWith("FROM subscriptions ORDER BY created_at DESC, name ASC")
    ) {
      const rows = [...this.state.subscriptions]
        .sort(
          (a, b) =>
            String(b.created_at).localeCompare(String(a.created_at)) ||
            a.name.localeCompare(b.name)
        )
        .map(({ raw_yaml: _raw, ...meta }) => meta);
      return { rows, rowCount: rows.length };
    }

    if (
      s.startsWith(
        "SELECT id, name, source_type, source_url, proxy_count, group_count, rule_count"
      ) &&
      (s.endsWith("FROM subscriptions WHERE id = $1") ||
        s.endsWith("FROM subscriptions WHERE id = $1 FOR UPDATE"))
    ) {
      const id = String(params[0]);
      const rows = this.state.subscriptions
        .filter((sub) => sub.id === id)
        .map(({ raw_yaml: _raw, ...meta }) => meta);
      return { rows, rowCount: rows.length };
    }

    if (
      s.startsWith(
        "SELECT id, name, source_type, source_url, raw_yaml, proxy_count"
      ) &&
      s.endsWith("FROM subscriptions WHERE id = $1")
    ) {
      const id = String(params[0]);
      const rows = this.state.subscriptions.filter((sub) => sub.id === id);
      return { rows, rowCount: rows.length };
    }

    if (s === "SELECT id FROM subscriptions WHERE id = $1 FOR UPDATE") {
      const id = String(params[0]);
      const rows = this.state.subscriptions
        .filter((sub) => sub.id === id)
        .map((sub) => ({ id: sub.id }));
      return { rows, rowCount: rows.length };
    }

    if (s === "SELECT id, name FROM subscriptions WHERE id = $1") {
      const id = String(params[0]);
      const rows = this.state.subscriptions
        .filter((sub) => sub.id === id)
        .map((sub) => ({ id: sub.id, name: sub.name }));
      return { rows, rowCount: rows.length };
    }

    if (
      s ===
      "SELECT id, name FROM subscriptions WHERE source_type = 'url' AND source_url = $1 LIMIT 1"
    ) {
      const url = String(params[0]);
      const found = this.state.subscriptions.find(
        (sub) => sub.source_type === "url" && sub.source_url === url
      );
      return {
        rows: found ? [{ id: found.id, name: found.name }] : [],
        rowCount: found ? 1 : 0,
      };
    }

    if (
      s ===
      "SELECT id, name FROM subscriptions WHERE source_type = 'url' AND source_url = $2 AND id <> $1 LIMIT 1"
    ) {
      const id = String(params[0]);
      const url = String(params[1]);
      const found = this.state.subscriptions.find(
        (sub) =>
          sub.source_type === "url" && sub.source_url === url && sub.id !== id
      );
      return {
        rows: found ? [{ id: found.id, name: found.name }] : [],
        rowCount: found ? 1 : 0,
      };
    }

    if (
      s ===
      "SELECT id, name FROM subscriptions WHERE LOWER(name) = LOWER($1) AND content_hash = $2 LIMIT 1"
    ) {
      const lowerName = String(params[0]).toLowerCase();
      const hash = String(params[1]);
      const found = this.state.subscriptions.find(
        (sub) =>
          sub.name.toLowerCase() === lowerName && sub.content_hash === hash
      );
      return {
        rows: found ? [{ id: found.id, name: found.name }] : [],
        rowCount: found ? 1 : 0,
      };
    }

    if (s === "SELECT name FROM subscriptions WHERE id = $1 FOR UPDATE") {
      const id = String(params[0]);
      const rows = this.state.subscriptions
        .filter((sub) => sub.id === id)
        .map((sub) => ({ name: sub.name }));
      return { rows, rowCount: rows.length };
    }

    if (s === "SELECT id FROM subscriptions WHERE id = ANY($1::text[])") {
      const ids = new Set(params[0] as string[]);
      const rows = this.state.subscriptions
        .filter((sub) => ids.has(sub.id))
        .map((sub) => ({ id: sub.id }));
      return { rows, rowCount: rows.length };
    }

    if (
      s ===
      "SELECT id FROM subscriptions WHERE is_default = TRUE AND status = 'active' ORDER BY created_at ASC"
    ) {
      const rows = [...this.state.subscriptions]
        .filter((sub) => sub.is_default && sub.status === "active")
        .sort((a, b) =>
          String(a.created_at).localeCompare(String(b.created_at))
        )
        .map((sub) => ({ id: sub.id }));
      return { rows, rowCount: rows.length };
    }

    if (s.startsWith("INSERT INTO subscriptions (")) {
      const [
        id,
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
      ] = params as [
        string,
        string,
        SubscriptionSourceType,
        string | null,
        string,
        number,
        number,
        number,
        number,
        number,
        number,
        string | null,
        SubscriptionStatus,
        boolean,
        string | null,
        string,
      ];
      if (this.state.subscriptions.some((sub) => sub.id === id)) {
        throw uniqueError("subscriptions_pkey");
      }
      const row: SubscriptionRow = {
        id,
        name,
        source_type: sourceType,
        source_url: sourceUrl,
        raw_yaml: rawYaml,
        proxy_count: proxyCount,
        group_count: groupCount,
        rule_count: ruleCount,
        upload_bytes: uploadBytes,
        download_bytes: downloadBytes,
        total_bytes: totalBytes,
        expire_at: expireAt,
        status,
        is_default: isDefault,
        last_fetched_at: lastFetchedAt,
        content_hash: contentHash,
        created_at: now,
        updated_at: now,
      };
      this.state.subscriptions.push(row);
      if (s.includes("RETURNING id, name, source_type, source_url, proxy_count")) {
        const { raw_yaml: _raw, ...meta } = row;
        return { rows: [meta], rowCount: 1 };
      }
      return { rows: [row], rowCount: 1 };
    }

    if (
      s.startsWith(
        "UPDATE subscriptions SET name = $2, source_type = $3, source_url = $4, upload_bytes = $5"
      )
    ) {
      const [
        id,
        name,
        sourceType,
        sourceUrl,
        uploadBytes,
        downloadBytes,
        totalBytes,
        expireAt,
        status,
        isDefault,
        lastFetchedAt,
      ] = params as [
        string,
        string,
        SubscriptionSourceType,
        string | null,
        number,
        number,
        number,
        string | null,
        SubscriptionStatus,
        boolean,
        string | null,
      ];
      const sub = this.state.subscriptions.find((item) => item.id === id);
      if (!sub) return { rows: [], rowCount: 0 };
      sub.name = name;
      sub.source_type = sourceType;
      sub.source_url = sourceUrl;
      sub.upload_bytes = uploadBytes;
      sub.download_bytes = downloadBytes;
      sub.total_bytes = totalBytes;
      sub.expire_at = expireAt;
      sub.status = status;
      sub.is_default = isDefault;
      sub.last_fetched_at = lastFetchedAt;
      sub.updated_at = now;
      if (s.includes("RETURNING id, name, source_type, source_url, proxy_count")) {
        const { raw_yaml: _raw, ...meta } = sub;
        return { rows: [meta], rowCount: 1 };
      }
      return { rows: [sub], rowCount: 1 };
    }

    if (s.startsWith("UPDATE subscriptions SET name = $2")) {
      const [
        id,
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
      ] = params as [
        string,
        string,
        SubscriptionSourceType,
        string | null,
        string,
        number,
        number,
        number,
        number,
        number,
        number,
        string | null,
        SubscriptionStatus,
        boolean,
        string | null,
        string,
      ];
      const sub = this.state.subscriptions.find((item) => item.id === id);
      if (!sub) return { rows: [], rowCount: 0 };
      sub.name = name;
      sub.source_type = sourceType;
      sub.source_url = sourceUrl;
      sub.raw_yaml = rawYaml;
      sub.proxy_count = proxyCount;
      sub.group_count = groupCount;
      sub.rule_count = ruleCount;
      sub.upload_bytes = uploadBytes;
      sub.download_bytes = downloadBytes;
      sub.total_bytes = totalBytes;
      sub.expire_at = expireAt;
      sub.status = status;
      sub.is_default = isDefault;
      sub.last_fetched_at = lastFetchedAt;
      sub.content_hash = contentHash;
      sub.updated_at = now;
      if (s.includes("RETURNING id, name, source_type, source_url, proxy_count")) {
        const { raw_yaml: _raw, ...meta } = sub;
        return { rows: [meta], rowCount: 1 };
      }
      return { rows: [sub], rowCount: 1 };
    }

    if (s.startsWith("UPDATE subscriptions SET raw_yaml = $2")) {
      const [
        id,
        rawYaml,
        proxyCount,
        groupCount,
        ruleCount,
        uploadBytes,
        downloadBytes,
        totalBytes,
        expireAt,
        contentHash,
      ] = params as [
        string,
        string,
        number,
        number,
        number,
        number,
        number,
        number,
        string | null,
        string,
      ];
      const sub = this.state.subscriptions.find((item) => item.id === id);
      if (!sub) return { rows: [], rowCount: 0 };
      sub.raw_yaml = rawYaml;
      sub.proxy_count = proxyCount;
      sub.group_count = groupCount;
      sub.rule_count = ruleCount;
      sub.upload_bytes = uploadBytes;
      sub.download_bytes = downloadBytes;
      sub.total_bytes = totalBytes;
      sub.expire_at = expireAt;
      sub.content_hash = contentHash;
      sub.last_fetched_at = now;
      sub.updated_at = now;
      if (s.includes("RETURNING id, name, source_type, source_url, proxy_count")) {
        const { raw_yaml: _raw, ...meta } = sub;
        return { rows: [meta], rowCount: 1 };
      }
      return { rows: [sub], rowCount: 1 };
    }

    if (s === "DELETE FROM subscriptions WHERE id = $1") {
      const id = String(params[0]);
      const idx = this.state.subscriptions.findIndex((item) => item.id === id);
      if (idx === -1) return { rows: [], rowCount: 0 };
      this.state.subscriptions.splice(idx, 1);
      this.state.userSubscriptions = this.state.userSubscriptions.filter(
        (us) => us.subscription_id !== id
      );
      return { rows: [], rowCount: 1 };
    }

    if (
      s ===
      "SELECT user_id, subscription_id FROM user_subscriptions ORDER BY assigned_at ASC"
    ) {
      const rows = [...this.state.userSubscriptions]
        .sort((a, b) => a.assigned_at.localeCompare(b.assigned_at))
        .map((us) => ({
          user_id: us.user_id,
          subscription_id: us.subscription_id,
        }));
      return { rows, rowCount: rows.length };
    }

    if (
      s ===
      "SELECT user_id FROM user_subscriptions WHERE subscription_id = $1 ORDER BY assigned_at ASC"
    ) {
      const subId = String(params[0]);
      const rows = this.state.userSubscriptions
        .filter((us) => us.subscription_id === subId)
        .sort((a, b) => a.assigned_at.localeCompare(b.assigned_at))
        .map((us) => ({ user_id: us.user_id }));
      return { rows, rowCount: rows.length };
    }

    if (
      s ===
      "SELECT us.subscription_id FROM user_subscriptions us JOIN subscriptions s ON s.id = us.subscription_id WHERE us.user_id = $1 ORDER BY s.created_at DESC, s.name ASC"
    ) {
      const userId = String(params[0]);
      const rows = this.state.userSubscriptions
        .filter((us) => us.user_id === userId)
        .map((us) => {
          const sub = this.state.subscriptions.find(
            (item) => item.id === us.subscription_id
          );
          return sub ? { us, sub } : null;
        })
        .filter(
          (x): x is { us: UserSubscriptionRow; sub: SubscriptionRow } =>
            x !== null
        )
        .sort(
          (a, b) =>
            String(b.sub.created_at).localeCompare(String(a.sub.created_at)) ||
            a.sub.name.localeCompare(b.sub.name)
        )
        .map(({ us }) => ({ subscription_id: us.subscription_id }));
      return { rows, rowCount: rows.length };
    }

    if (
      s.includes(
        "FROM user_subscriptions us JOIN subscriptions s ON s.id = us.subscription_id"
      ) &&
      s.includes("WHERE us.user_id = $1 AND s.status = 'active'")
    ) {
      const userId = String(params[0]);
      const rows = this.state.userSubscriptions
        .filter((us) => us.user_id === userId)
        .map((us) =>
          this.state.subscriptions.find(
            (item) => item.id === us.subscription_id && item.status === "active"
          )
        )
        .filter((x): x is SubscriptionRow => x !== undefined)
        .sort(
          (a, b) =>
            String(a.created_at).localeCompare(String(b.created_at)) ||
            a.name.localeCompare(b.name)
        )
        .map((sub) => ({
          id: sub.id,
          name: sub.name,
          raw_yaml: sub.raw_yaml,
          content_hash: sub.content_hash,
          proxy_count: sub.proxy_count,
          group_count: sub.group_count,
          rule_count: sub.rule_count,
          upload_bytes: sub.upload_bytes,
          download_bytes: sub.download_bytes,
          total_bytes: sub.total_bytes,
          expire_at: sub.expire_at,
          updated_at: sub.updated_at,
        }));
      return { rows, rowCount: rows.length };
    }

    if (
      s ===
      "INSERT INTO user_subscriptions (user_id, subscription_id) VALUES ($1, $2) ON CONFLICT (user_id, subscription_id) DO NOTHING"
    ) {
      const [userId, subId] = params as [string, string];
      const exists = this.state.userSubscriptions.some(
        (us) => us.user_id === userId && us.subscription_id === subId
      );
      if (!exists) {
        this.state.userSubscriptions.push({
          user_id: userId,
          subscription_id: subId,
          assigned_at: now,
        });
        return { rows: [], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    }

    if (s === "DELETE FROM user_subscriptions WHERE subscription_id = $1") {
      const subId = String(params[0]);
      const before = this.state.userSubscriptions.length;
      this.state.userSubscriptions = this.state.userSubscriptions.filter(
        (us) => us.subscription_id !== subId
      );
      return { rows: [], rowCount: before - this.state.userSubscriptions.length };
    }

    if (s === "DELETE FROM user_subscriptions WHERE user_id = $1") {
      const userId = String(params[0]);
      const before = this.state.userSubscriptions.length;
      this.state.userSubscriptions = this.state.userSubscriptions.filter(
        (us) => us.user_id !== userId
      );
      return { rows: [], rowCount: before - this.state.userSubscriptions.length };
    }

    if (
      s ===
      "DELETE FROM user_subscriptions WHERE user_id = $1 AND subscription_id = $2"
    ) {
      const [userId, subId] = params as [string, string];
      const before = this.state.userSubscriptions.length;
      this.state.userSubscriptions = this.state.userSubscriptions.filter(
        (us) => !(us.user_id === userId && us.subscription_id === subId)
      );
      return { rows: [], rowCount: before - this.state.userSubscriptions.length };
    }

    // Audit logs
    if (s.startsWith("INSERT INTO audit_logs (")) {
      const [
        actorUserId,
        actorType,
        actorName,
        action,
        targetType,
        targetId,
        detailJson,
      ] = params as [string | null, string, string, string, string, string, string];
      const entry: AuditLogRow = {
        id: this.state.nextAuditId++,
        actor_user_id: actorUserId,
        actor_type: actorType,
        actor_name: actorName,
        action,
        target_type: targetType,
        target_id: targetId,
        detail: JSON.parse(detailJson),
        created_at: now,
      };
      this.state.auditLogs.push(entry);
      return { rows: [entry], rowCount: 1 };
    }

    if (
      s.startsWith(
        "SELECT id, actor_user_id, actor_type, actor_name, action, target_type, target_id, detail, created_at FROM audit_logs"
      )
    ) {
      const limit = Number(params[0]);
      const rows = [...this.state.auditLogs]
        .sort(
          (a, b) =>
            String(b.created_at).localeCompare(String(a.created_at)) ||
            Number(b.id) - Number(a.id)
        )
        .slice(0, limit);
      return { rows, rowCount: rows.length };
    }

    // ---- APP_RELEASES TABLE ----
    if (s === "LOCK TABLE app_releases IN SHARE ROW EXCLUSIVE MODE") {
      return { rows: [], rowCount: 0 };
    }
    if (
      s.includes("FROM app_releases WHERE platform = $1 AND is_active = TRUE")
    ) {
      const platform = String(params[0]);
      const rows = this.state.appReleases
        .filter((r) => r.platform === platform && Boolean(r.is_active))
        .sort(
          (a, b) =>
            String(b.published_at).localeCompare(String(a.published_at)) ||
            String(b.updated_at).localeCompare(String(a.updated_at))
        )
        .slice(0, 1);
      return { rows, rowCount: rows.length };
    }

    if (
      s.includes("FROM app_releases WHERE platform = $1 ORDER BY is_active DESC")
    ) {
      const platform = String(params[0]);
      const limit = Number(params[1]) || 30;
      const rows = this.state.appReleases
        .filter((r) => r.platform === platform)
        .sort(
          (a, b) =>
            Number(Boolean(b.is_active)) - Number(Boolean(a.is_active)) ||
            String(b.published_at).localeCompare(String(a.published_at)) ||
            String(b.updated_at).localeCompare(String(a.updated_at))
        )
        .slice(0, limit);
      return { rows, rowCount: rows.length };
    }

    if (s.startsWith("SELECT ") && s.includes("FROM app_releases WHERE id = $1")) {
      const id = String(params[0]);
      const rows = this.state.appReleases.filter((r) => r.id === id);
      return { rows, rowCount: rows.length };
    }

    if (
      s ===
      "UPDATE app_releases SET is_active = FALSE, updated_at = NOW() WHERE platform = $1 AND is_active = TRUE"
    ) {
      const platform = String(params[0]);
      let count = 0;
      for (const r of this.state.appReleases) {
        if (r.platform === platform && r.is_active) {
          r.is_active = false;
          r.updated_at = now;
          count++;
        }
      }
      return { rows: [], rowCount: count };
    }

    if (
      s ===
      "UPDATE app_releases SET is_active = FALSE, updated_at = NOW() WHERE platform = $1 AND is_active = TRUE AND id <> $2"
    ) {
      const platform = String(params[0]);
      const excludeId = String(params[1]);
      let count = 0;
      for (const r of this.state.appReleases) {
        if (r.platform === platform && r.is_active && r.id !== excludeId) {
          r.is_active = false;
          r.updated_at = now;
          count++;
        }
      }
      return { rows: [], rowCount: count };
    }

    if (s.startsWith("INSERT INTO app_releases (")) {
      const [
        id,
        platform,
        version,
        build,
        downloadUrl,
        sha256,
        releaseNotes,
        forceUpdate,
        isActive,
        publishedBy,
      ] = params as [
        string,
        AppReleaseRow["platform"],
        string,
        number,
        string,
        string,
        string,
        boolean,
        boolean,
        string,
      ];
      const row: AppReleaseRow = {
        id,
        platform,
        version,
        build,
        download_url: downloadUrl,
        sha256,
        release_notes: releaseNotes,
        force_update: Boolean(forceUpdate),
        is_active: Boolean(isActive),
        published_by: publishedBy,
        published_at: now,
        updated_at: now,
      };
      this.state.appReleases.push(row);
      return { rows: [row], rowCount: 1 };
    }

    if (
      s.startsWith(
        "UPDATE app_releases SET version = $1, build = $2, download_url = $3"
      )
    ) {
      const [
        version,
        build,
        downloadUrl,
        sha256,
        releaseNotes,
        forceUpdate,
        isActive,
        id,
      ] = params as [
        string,
        number,
        string,
        string,
        string,
        boolean,
        boolean,
        string,
      ];
      const row = this.state.appReleases.find((r) => r.id === id);
      if (!row) {
        return { rows: [], rowCount: 0 };
      }
      row.version = version;
      row.build = build;
      row.download_url = downloadUrl;
      row.sha256 = sha256;
      row.release_notes = releaseNotes;
      row.force_update = Boolean(forceUpdate);
      row.is_active = Boolean(isActive);
      row.updated_at = now;
      return { rows: [row], rowCount: 1 };
    }

    if (s.startsWith("DELETE FROM app_releases WHERE id = $1")) {
      const id = String(params[0]);
      const idx = this.state.appReleases.findIndex((r) => r.id === id && (params[1] == null || r.platform === params[1]));
      if (idx < 0) {
        return { rows: [], rowCount: 0 };
      }
      const [removed] = this.state.appReleases.splice(idx, 1);
      return { rows: removed ? [removed] : [], rowCount: removed ? 1 : 0 };
    }

    throw new Error(`MockDB unhandled SQL: ${s}`);
  }

  private assertAdminUnique(
    username: string,
    email: string,
    excludeId?: string
  ): void {
    const uLower = username.toLowerCase();
    const eLower = email.toLowerCase();
    for (const a of this.state.admins) {
      if (excludeId && a.id === excludeId) {
        continue;
      }
      if (a.username.toLowerCase() === uLower) {
        throw uniqueError("idx_admins_username_lower");
      }
      if (a.email.toLowerCase() === eLower) {
        throw uniqueError("idx_admins_email_lower");
      }
    }
  }

  private assertUserUnique(
    username: string,
    email: string,
    excludeId?: string
  ): void {
    const uLower = username.toLowerCase();
    const eLower = email.toLowerCase();
    for (const u of this.state.users) {
      if (excludeId && u.id === excludeId) {
        continue;
      }
      if (u.username.toLowerCase() === uLower) {
        throw uniqueError("idx_users_username_lower");
      }
      if (u.email.toLowerCase() === eLower) {
        throw uniqueError("idx_users_email_lower");
      }
    }
  }
}
