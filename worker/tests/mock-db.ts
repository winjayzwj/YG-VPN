import { randomUUID } from "node:crypto";
import type { DbPool, DbQueryable, QueryResult } from "../src/db.js";
import type {
  AdminRow,
  AdminSessionRow,
  AppCacheRow,
  AuditLogRow,
  DeviceRow,
  NodeRow,
  UserRow,
} from "../src/types.js";

interface UserNodeRow {
  user_id: string;
  node_id: string;
  is_default: boolean;
  granted_at: string;
  granted_by: string | null;
}

interface MockState {
  admins: AdminRow[];
  adminSessions: AdminSessionRow[];
  appCache: AppCacheRow[];
  users: UserRow[];
  nodes: NodeRow[];
  userNodes: UserNodeRow[];
  devices: DeviceRow[];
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
    users: [],
    nodes: [],
    userNodes: [],
    devices: [],
    auditLogs: [],
    nextAuditId: 1,
  };

  pingFails = false;
  failAppCache = false;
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
        created_at: now,
        updated_at: now,
      };
      this.state.users.push(row);
      return { rows: [row], rowCount: 1 };
    }

    // INSERT INTO users (admin create account)
    if (
      s.startsWith(
        "INSERT INTO users (username, email, role, is_admin, status, password_hash, max_devices, expires_at)"
      )
    ) {
      const [username, email, role, isAdmin, pwHash, maxDevices, expiresAt] =
        params as [string, string, string, boolean, string, number, string | null];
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
        created_at: now,
        updated_at: now,
      };
      this.state.users.push(row);
      return { rows: [row], rowCount: 1 };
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
      user.updated_at = now;
      return { rows: [user], rowCount: 1 };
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
      this.state.devices = this.state.devices.filter((d) => d.user_id !== id);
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
        .map((n) => ({
          ...n,
          assigned_count: this.state.userNodes.filter(
            (un) => un.node_id === n.id
          ).length,
        }));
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
        created_at: now,
        updated_at: now,
      };
      this.state.nodes.push(row);
      return { rows: [row], rowCount: 1 };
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
      return { rows: [], rowCount: 1 };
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
