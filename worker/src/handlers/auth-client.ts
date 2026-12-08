import type { Context } from "hono";
import {
  ACCOUNT_LOCKOUT_MS,
  ADMIN_SESSION_PREFIX,
  ADMIN_SESSION_TTL_SEC,
  CLIENT_ACCESS_TOKEN_TTL_SEC,
  CLIENT_REFRESH_TOKEN_TTL_SEC,
  MAX_FAILED_LOGIN_ATTEMPTS,
  TokenManager,
  dummyVerifyPassword,
  extractBearerToken,
  generateAdminSessionToken,
  hashPassword,
  hashSessionToken,
  verifyPassword,
  type TokenClaims,
} from "../crypto.js";
import {
  ADMIN_SELECT_COLS,
  CACHE_NS_BOOTSTRAP,
  CACHE_NS_CLIENT_SYNC,
  CACHE_TTL_CLIENT_SYNC_SEC,
  DEVICE_SELECT_COLS,
  MAX_TRAFFIC_DELTA_BYTES,
  USER_SELECT_COLS,
  adminToCurrentUser,
  allocateTunnelIP,
  clientSyncCacheKey,
  currentPeriodMonth,
  deviceToView,
  getActiveAppRelease,
  getAdminById,
  getAdminByIdentifier,
  getNodeMonthlyTraffic,
  getNodesMonthlyTrafficMap,
  getUserById,
  getUserByIdentifier,
  getUserDeviceMonthlyTrafficMap,
  getUserMonthlyTraffic,
  isUniqueViolation,
  isValidAvatarId,
  listUserActiveDevices,
  makeNodeTrafficSummary,
  makeTrafficTotals,
  nodeToClientView,
  pgCacheGet,
  pgCacheInvalidateNamespaces,
  pgCacheSet,
  recordMonthlyTrafficDelta,
  resolveNodeQuotaBytes,
  subscriptionToClientView,
  userToSummary,
  writeAuditLog,
  type DbPool,
} from "../db.js";
import {
  getStringField,
  jsonError,
  jsonErrorWithRemaining,
  jsonOk,
  readJsonObject,
  runDeferred,
  scheduleBackground,
} from "../http.js";
import type { NodeAgentClient } from "../node-agent.js";
import type { TcpProbeFn } from "../node-probe.js";
import type {
  AdminCurrentUserView,
  AdminRow,
  AppReleasePlatform,
  AdminSessionRow,
  ClientNodeView,
  ClientSubscriptionView,
  DeviceRow,
  DeviceView,
  NodeRow,
  SubscriptionRow,
  UserRow,
  WorkerEnv,
} from "../types.js";
import {
  formatRFC3339,
  isValidUUID,
  isValidUsername,
  parseReleasePlatform,
  toDate,
  validateNodeId,
} from "../validation.js";

export const API_VERSION = "1.0.0";
export const ADMIN_SESSION_COOKIE = "yg_vpn_admin_session";

const ADMIN_SESSION_TOUCH_INTERVAL_MS = 5 * 60 * 1000;
const ADMIN_SESSION_SLIDE_THRESHOLD_MS = 6 * 24 * 60 * 60 * 1000;

interface AdminSessionJoinedRow extends AdminRow {
  session_id: string;
  session_expires_at: Date | string;
  session_last_seen_at: Date | string;
  session_revoked_at: Date | string | null;
  session_created_at: Date | string;
}

function extractUserAgent(c: Context<{ Bindings: WorkerEnv }>): string {
  return (c.req.header("User-Agent") ?? "").trim().slice(0, 256);
}

function extractClientIP(c: Context<{ Bindings: WorkerEnv }>): string {
  const cfIp = (c.req.header("CF-Connecting-IP") ?? "").trim();
  if (cfIp) {
    return cfIp.slice(0, 128);
  }
  const xff = c.req.header("X-Forwarded-For") ?? "";
  const first = (xff.split(",")[0] ?? "").trim();
  return first.slice(0, 128);
}

function extractCookieValue(cookieHeader: string | undefined, name: string): string {
  if (!cookieHeader) return "";
  const prefix = `${name}=`;
  for (const part of cookieHeader.split(";")) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) {
      const raw = trimmed.slice(prefix.length).trim();
      try {
        return decodeURIComponent(raw);
      } catch {
        return raw;
      }
    }
  }
  return "";
}

function isSecureRequest(c: Context<{ Bindings: WorkerEnv }>): boolean {
  const forwardedProto = (c.req.header("X-Forwarded-Proto") ?? "").toLowerCase();
  if (forwardedProto === "https") return true;
  try {
    return new URL(c.req.url).protocol === "https:";
  } catch {
    return false;
  }
}

export function buildAdminSessionCookie(
  c: Context<{ Bindings: WorkerEnv }>,
  token: string,
  maxAgeSec: number
): string {
  const parts = [
    `${ADMIN_SESSION_COOKIE}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${Math.max(0, Math.floor(maxAgeSec))}`,
  ];
  if (isSecureRequest(c)) {
    parts.push("Secure");
  }
  return parts.join("; ");
}

function extractRawAuthToken(c: Context<{ Bindings: WorkerEnv }>): string {
  return (
    extractBearerToken(c.req.header("Authorization")) ||
    extractCookieValue(c.req.header("Cookie"), ADMIN_SESSION_COOKIE)
  );
}

export interface RuntimeServices {
  getDb(): DbPool;
  getTokens(): TokenManager;
  getAgent(): NodeAgentClient;
  fetchSubscription: typeof fetch;
  fetchGithub: typeof fetch;
  probeTcp: TcpProbeFn;
  now(): Date;
}

type ClaimsCheckResult =
  | { ok: true; claims: TokenClaims }
  | { ok: false; response: Response };

export type AdminAuthResult =
  | { ok: true; claims: TokenClaims; admin: AdminRow; sessionId: string | null }
  | { ok: false; response: Response };

export type ClientAuthResult =
  | { ok: true; claims: TokenClaims; user: UserRow; device: DeviceRow }
  | { ok: false; response: Response };

function verifyJwtToken(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices,
  rawToken: string
): ClaimsCheckResult {
  let tokens: TokenManager;
  try {
    tokens = services.getTokens();
  } catch {
    return {
      ok: false,
      response: jsonError(c, 500, "internal_error", "认证服务密钥未正确配置"),
    };
  }

  const verified = tokens.verifyAccessToken(rawToken);
  if (verified.kind === "expired") {
    return {
      ok: false,
      response: jsonError(c, 401, "token_expired", "访问令牌已过期"),
    };
  }
  if (verified.kind === "invalid") {
    return {
      ok: false,
      response: jsonError(c, 401, "unauthorized", "访问令牌无效"),
    };
  }

  return { ok: true, claims: verified.value };
}

/**
 * Authenticates `/api/v1/admin/*` requests strictly against `admin_sessions` + `admins`
 * (with legacy HS256 `web-admin` JWT compatibility).
 */
export async function authenticateAdmin(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<AdminAuthResult> {
  const rawToken = extractRawAuthToken(c);
  if (!rawToken) {
    return {
      ok: false,
      response: jsonError(c, 401, "unauthorized", "缺少有效的认证令牌"),
    };
  }

  const db = services.getDb();
  const now = services.now();

  // Primary path: PostgreSQL-backed opaque session token (`ygas_...`)
  if (rawToken.startsWith(ADMIN_SESSION_PREFIX)) {
    const tokenHash = hashSessionToken(rawToken);
    let row: AdminSessionJoinedRow | undefined;
    try {
      const res = await db.query<AdminSessionJoinedRow>(
        `SELECT s.id AS session_id,
                s.expires_at AS session_expires_at,
                s.last_seen_at AS session_last_seen_at,
                s.revoked_at AS session_revoked_at,
                s.created_at AS session_created_at,
                a.id, a.username, a.email, a.role, a.status, a.password_hash,
                a.failed_login_attempts, a.locked_until, a.last_login_at,
                a.created_at, a.updated_at
         FROM admin_sessions s
         JOIN admins a ON a.id = s.admin_id
         WHERE s.token_hash = $1`,
        [tokenHash]
      );
      row = res.rows[0];
    } catch {
      return {
        ok: false,
        response: jsonError(c, 500, "internal_error", "校验管理员会话失败"),
      };
    }

    if (!row || row.session_revoked_at !== null) {
      return {
        ok: false,
        response: jsonError(c, 401, "unauthorized", "管理员会话无效或已注销"),
      };
    }

    const expiresAt = toDate(row.session_expires_at);
    if (!expiresAt || expiresAt.getTime() <= now.getTime()) {
      return {
        ok: false,
        response: jsonError(c, 401, "token_expired", "管理员会话已过期，请重新登录"),
      };
    }

    const admin: AdminRow = {
      id: row.id,
      username: row.username,
      email: row.email,
      role: row.role,
      status: row.status,
      password_hash: row.password_hash,
      failed_login_attempts: row.failed_login_attempts,
      locked_until: row.locked_until,
      last_login_at: row.last_login_at,
      created_at: row.created_at,
      updated_at: row.updated_at,
    };

    if (admin.status !== "active") {
      return {
        ok: false,
        response: jsonError(c, 403, "account_disabled", "该管理员账号已被停用"),
      };
    }

    const lastSeenAt = toDate(row.session_last_seen_at);
    let effectiveExpiresAt = expiresAt;
    if (
      !lastSeenAt ||
      now.getTime() - lastSeenAt.getTime() > ADMIN_SESSION_TOUCH_INTERVAL_MS
    ) {
      const remainingMs = expiresAt.getTime() - now.getTime();
      if (remainingMs < ADMIN_SESSION_SLIDE_THRESHOLD_MS) {
        effectiveExpiresAt = new Date(
          now.getTime() + ADMIN_SESSION_TTL_SEC * 1000
        );
        await runDeferred(
          c,
          db.query(
            `UPDATE admin_sessions SET last_seen_at = NOW(), expires_at = $2 WHERE id = $1`,
            [row.session_id, effectiveExpiresAt.toISOString()]
          )
        );
      } else {
        await runDeferred(
          c,
          db.query(`UPDATE admin_sessions SET last_seen_at = NOW() WHERE id = $1`, [
            row.session_id,
          ])
        );
      }
    }

    const createdAt = toDate(row.session_created_at) ?? now;
    const claims: TokenClaims = {
      sub: admin.id,
      usr: admin.username,
      adm: true,
      typ: "web-admin",
      iat: Math.floor(createdAt.getTime() / 1000),
      exp: Math.floor(effectiveExpiresAt.getTime() / 1000),
      jti: row.session_id,
    };

    return { ok: true, claims, admin, sessionId: row.session_id };
  }

  // Legacy HS256 JWT compatibility path (three dot-separated segments)
  if (rawToken.split(".").length !== 3) {
    return {
      ok: false,
      response: jsonError(c, 401, "unauthorized", "访问令牌无效"),
    };
  }

  const check = verifyJwtToken(c, services, rawToken);
  if (!check.ok) {
    return check;
  }

  const { claims } = check;
  if (claims.typ !== "web-admin" || !claims.adm) {
    return {
      ok: false,
      response: jsonError(c, 403, "forbidden", "需要管理员权限"),
    };
  }

  let admin: AdminRow | null;
  try {
    admin = await getAdminById(db, claims.sub);
  } catch {
    return {
      ok: false,
      response: jsonError(c, 500, "internal_error", "校验管理员状态失败"),
    };
  }

  if (!admin) {
    return {
      ok: false,
      response: jsonError(c, 401, "unauthorized", "管理员账号不存在"),
    };
  }
  if (admin.status !== "active") {
    return {
      ok: false,
      response: jsonError(c, 403, "account_disabled", "该管理员账号已被停用"),
    };
  }

  return { ok: true, claims, admin, sessionId: null };
}

/**
 * Authenticates `/api/v1/client/*` requests strictly against `users` + `devices`.
 * Rejects `web-admin` tokens (both opaque PG sessions and legacy JWTs) and requires
 * an active, unexpired VPN user and non-revoked device.
 */
export async function authenticateClient(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<ClientAuthResult> {
  const rawToken = extractRawAuthToken(c);
  if (!rawToken) {
    return {
      ok: false,
      response: jsonError(c, 401, "unauthorized", "缺少有效的 Bearer 认证令牌"),
    };
  }
  if (rawToken.startsWith(ADMIN_SESSION_PREFIX)) {
    return {
      ok: false,
      response: jsonError(c, 403, "forbidden", "管理员令牌不能访问 VPN 客户端接口"),
    };
  }

  const check = verifyJwtToken(c, services, rawToken);
  if (!check.ok) {
    return check;
  }

  const { claims } = check;
  if (claims.typ !== "macos" && claims.typ !== "windows") {
    return {
      ok: false,
      response: jsonError(c, 403, "forbidden", "管理员令牌不能访问 VPN 客户端接口"),
    };
  }

  if (!claims.did) {
    return {
      ok: false,
      response: jsonError(c, 401, "unauthorized", "缺少有效的设备会话"),
    };
  }

  const db = services.getDb();
  let user: UserRow | null;
  try {
    user = await getUserById(db, claims.sub);
  } catch {
    return {
      ok: false,
      response: jsonError(c, 500, "internal_error", "校验账号状态失败"),
    };
  }
  if (!user) {
    return {
      ok: false,
      response: jsonError(c, 401, "unauthorized", "账号不存在"),
    };
  }

  const now = services.now();
  if (user.status !== "active") {
    return {
      ok: false,
      response: jsonError(c, 403, "account_disabled", "该账号已被停用"),
    };
  }
  const expiresAt = toDate(user.expires_at);
  if (expiresAt && expiresAt.getTime() < now.getTime()) {
    return {
      ok: false,
      response: jsonError(c, 403, "account_expired", "该账号已过期"),
    };
  }

  try {
    const devRes = await db.query<DeviceRow>(
      `SELECT ${DEVICE_SELECT_COLS} FROM devices WHERE id = $1 AND user_id = $2`,
      [claims.did, user.id]
    );
    const found = devRes.rows[0];
    if (!found) {
      return {
        ok: false,
        response: jsonError(c, 401, "token_expired", "设备会话不存在或已被移除"),
      };
    }
    if (found.revoked_at !== null) {
      return {
        ok: false,
        response: jsonError(c, 401, "token_expired", "当前设备已被吊销，请重新登录"),
      };
    }
    return { ok: true, claims, user, device: found };
  } catch {
    return {
      ok: false,
      response: jsonError(c, 500, "internal_error", "校验设备状态失败"),
    };
  }
}

export async function handleHealth(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  try {
    const db = services.getDb();
    const latencyMs = await db.pingLatency();
    return jsonOk(c, {
      ok: true,
      db: "connected",
      latencyMs,
      version: API_VERSION,
    });
  } catch {
    return jsonOk(
      c,
      {
        ok: false,
        db: "disconnected",
        latencyMs: 0,
        version: API_VERSION,
      },
      503
    );
  }
}

async function handleAdminLogin(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices,
  identifier: string,
  password: string
): Promise<Response> {
  const db = services.getDb();
  const now = services.now();
  const userAgent = extractUserAgent(c);
  const ipAddress = extractClientIP(c);

  let admin: AdminRow | null;
  try {
    admin = await getAdminByIdentifier(db, identifier);
  } catch {
    return jsonError(c, 500, "internal_error", "登录查询失败");
  }

  if (!admin) {
    await dummyVerifyPassword(password);
    return jsonError(c, 401, "invalid_credentials", "账号或密码错误");
  }

  const lockedUntil = toDate(admin.locked_until);
  if (lockedUntil && lockedUntil.getTime() > now.getTime()) {
    const mins = Math.floor((lockedUntil.getTime() - now.getTime()) / 60_000) + 1;
    return jsonError(
      c,
      429,
      "account_locked",
      `密码连续错误次数过多，账号已锁定，请约 ${mins} 分钟后重试`
    );
  }

  const passwordValid = await verifyPassword(password, admin.password_hash);
  if (!passwordValid) {
    let attempts = Number(admin.failed_login_attempts);
    if (lockedUntil && lockedUntil.getTime() <= now.getTime()) {
      attempts = 0;
    }
    attempts += 1;
    const nextLockedUntil =
      attempts >= MAX_FAILED_LOGIN_ATTEMPTS
        ? new Date(now.getTime() + ACCOUNT_LOCKOUT_MS)
        : null;

    await db
      .query(
        `UPDATE admins SET failed_login_attempts = $2, locked_until = $3, updated_at = NOW() WHERE id = $1`,
        [admin.id, attempts, nextLockedUntil ? nextLockedUntil.toISOString() : null]
      )
      .catch(() => {});

    if (nextLockedUntil) {
      await writeAuditLog(db, {
        actorUserId: admin.id,
        actorType: "admin",
        actorName: admin.username,
        action: "auth.account_locked",
        targetType: "admin",
        targetId: admin.id,
        detail: { clientType: "web-admin", attempts },
      });
      return jsonErrorWithRemaining(
        c,
        429,
        "account_locked",
        "密码连续错误 5 次，账号已锁定 15 分钟",
        0
      );
    }

    const remaining = MAX_FAILED_LOGIN_ATTEMPTS - attempts;
    return jsonErrorWithRemaining(
      c,
      401,
      "invalid_credentials",
      `账号或密码错误，还可尝试 ${remaining} 次`,
      remaining
    );
  }

  if (admin.status !== "active") {
    return jsonError(c, 403, "account_disabled", "该管理员账号已被停用，请联系其他管理员");
  }

  type AdminLoginTxOutcome =
    | { kind: "error"; status: 403 | 500; code: string; message: string }
    | {
        kind: "ok";
        body: {
          accessToken: string;
          sessionId: string;
          expiresIn: number;
          refreshToken: string;
          user: AdminCurrentUserView;
          device: null;
        };
      };

  let outcome: AdminLoginTxOutcome;
  try {
    outcome = await db.withTransaction<AdminLoginTxOutcome>(async (tx) => {
      const lockedRes = await tx.query<AdminRow>(
        `SELECT ${ADMIN_SELECT_COLS} FROM admins WHERE id = $1 FOR UPDATE`,
        [admin.id]
      );
      const lockedAdmin = lockedRes.rows[0];
      if (!lockedAdmin) {
        return {
          kind: "error",
          status: 500,
          code: "internal_error",
          message: "读取管理员状态失败",
        };
      }
      if (lockedAdmin.status !== "active") {
        return {
          kind: "error",
          status: 403,
          code: "account_disabled",
          message: "该管理员账号已被停用，请联系其他管理员",
        };
      }

      const updRes = await tx.query<AdminRow>(
        `UPDATE admins
         SET failed_login_attempts = 0, locked_until = NULL, last_login_at = NOW(), updated_at = NOW()
         WHERE id = $1
         RETURNING ${ADMIN_SELECT_COLS}`,
        [lockedAdmin.id]
      );
      const updatedAdmin = updRes.rows[0] ?? {
        ...lockedAdmin,
        failed_login_attempts: 0,
        locked_until: null,
        last_login_at: now.toISOString(),
      };

      const { token: sessionToken, hash: tokenHash } =
        generateAdminSessionToken();
      const expiresAtIso = new Date(
        now.getTime() + ADMIN_SESSION_TTL_SEC * 1000
      ).toISOString();

      const sessRes = await tx.query<AdminSessionRow>(
        `INSERT INTO admin_sessions (admin_id, token_hash, user_agent, ip_address, expires_at)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, admin_id, token_hash, user_agent, ip_address, expires_at, last_seen_at, revoked_at, created_at`,
        [updatedAdmin.id, tokenHash, userAgent, ipAddress, expiresAtIso]
      );
      const session = sessRes.rows[0];
      if (!session) {
        return {
          kind: "error",
          status: 500,
          code: "internal_error",
          message: "创建管理员会话失败",
        };
      }

      return {
        kind: "ok",
        body: {
          accessToken: sessionToken,
          sessionId: session.id,
          expiresIn: ADMIN_SESSION_TTL_SEC,
          refreshToken: "",
          user: adminToCurrentUser(updatedAdmin),
          device: null,
        },
      };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "提交登录会话失败");
  }

  if (outcome.kind === "error") {
    return jsonError(c, outcome.status, outcome.code, outcome.message);
  }

  await runDeferred(
    c,
    db.query(
      `DELETE FROM admin_sessions WHERE expires_at < NOW() - INTERVAL '7 days'`
    )
  );
  await runDeferred(
    c,
    writeAuditLog(db, {
      actorUserId: outcome.body.user.id,
      actorType: "admin",
      actorName: outcome.body.user.username,
      action: "auth.admin_login",
      targetType: "admin",
      targetId: outcome.body.user.id,
      detail: {
        clientType: "web-admin",
        sessionId: outcome.body.sessionId,
        ipAddress,
      },
    })
  );

  const res = jsonOk(c, outcome.body, 200);
  res.headers.append(
    "Set-Cookie",
    buildAdminSessionCookie(c, outcome.body.accessToken, outcome.body.expiresIn)
  );
  return res;
}

async function handleClientLogin(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices,
  tokens: TokenManager,
  clientType: AppReleasePlatform,
  req: Record<string, unknown>,
  identifier: string,
  password: string
): Promise<Response> {
  const fp = (getStringField(req, "deviceFingerprint") ?? "").trim();
  if (!fp) {
    return jsonError(c, 400, "bad_request", "缺少设备标识（deviceFingerprint）");
  }

  const db = services.getDb();
  const now = services.now();

  let user: UserRow | null;
  try {
    user = await getUserByIdentifier(db, identifier);
  } catch {
    return jsonError(c, 500, "internal_error", "登录查询失败");
  }

  if (!user) {
    let matchingAdmin: AdminRow | null = null;
    try {
      matchingAdmin = await getAdminByIdentifier(db, identifier);
    } catch {
      // Ignore secondary lookup failure and fall through to constant-time dummy verify.
    }
    await dummyVerifyPassword(password);
    if (matchingAdmin) {
      return jsonError(
        c,
        403,
        "admin_account_not_for_vpn",
        "这是管理后台管理员账号，不能直接登录 VPN 客户端；请在管理后台「VPN 用户」中创建成员账号并分配节点。"
      );
    }
    return jsonError(c, 401, "invalid_credentials", "账号或密码错误");
  }

  const lockedUntil = toDate(user.locked_until);
  if (lockedUntil && lockedUntil.getTime() > now.getTime()) {
    const mins = Math.floor((lockedUntil.getTime() - now.getTime()) / 60_000) + 1;
    return jsonError(
      c,
      429,
      "account_locked",
      `密码连续错误次数过多，账号已锁定，请约 ${mins} 分钟后重试`
    );
  }

  const passwordValid = await verifyPassword(password, user.password_hash);
  if (!passwordValid) {
    let attempts = Number(user.failed_login_attempts);
    if (lockedUntil && lockedUntil.getTime() <= now.getTime()) {
      attempts = 0;
    }
    attempts += 1;
    const nextLockedUntil =
      attempts >= MAX_FAILED_LOGIN_ATTEMPTS
        ? new Date(now.getTime() + ACCOUNT_LOCKOUT_MS)
        : null;

    await db
      .query(
        `UPDATE users SET failed_login_attempts = $2, locked_until = $3, updated_at = NOW() WHERE id = $1`,
        [user.id, attempts, nextLockedUntil ? nextLockedUntil.toISOString() : null]
      )
      .catch(() => {});

    if (nextLockedUntil) {
      await writeAuditLog(db, {
        actorUserId: user.id,
        actorType: "user",
        actorName: user.username,
        action: "auth.account_locked",
        targetType: "user",
        targetId: user.id,
        detail: { clientType, attempts },
      });
      return jsonErrorWithRemaining(
        c,
        429,
        "account_locked",
        "密码连续错误 5 次，账号已锁定 15 分钟",
        0
      );
    }

    const remaining = MAX_FAILED_LOGIN_ATTEMPTS - attempts;
    return jsonErrorWithRemaining(
      c,
      401,
      "invalid_credentials",
      `账号或密码错误，还可尝试 ${remaining} 次`,
      remaining
    );
  }

  if (user.status !== "active") {
    return jsonError(c, 403, "account_disabled", "该账号已被停用，请联系管理员");
  }
  const expiresAt = toDate(user.expires_at);
  if (expiresAt && expiresAt.getTime() < now.getTime()) {
    return jsonError(c, 403, "account_expired", "该账号已过期，请联系管理员续期");
  }

  const rawDeviceName = (getStringField(req, "deviceName") ?? "").trim();
  const deviceName = rawDeviceName || (clientType === "windows" ? "Windows Device" : "macOS Device");
  const osVersion = (getStringField(req, "osVersion") ?? "").trim() || (clientType === "windows" ? "Windows" : "");
  const wgPublicKey = (getStringField(req, "wgPublicKey") ?? "").trim();

  type ClientLoginTxOutcome =
    | { kind: "error"; status: 403 | 500; code: string; message: string }
    | {
        kind: "ok";
        body: {
          accessToken: string;
          expiresIn: number;
          refreshToken: string;
          user: ReturnType<typeof userToSummary>;
          device: ReturnType<typeof deviceToView>;
        };
        peerToSync?: { publicKey: string; allowedIPs: string };
      };

  let outcome: ClientLoginTxOutcome;
  try {
    outcome = await db.withTransaction<ClientLoginTxOutcome>(async (tx) => {
      const lockedRes = await tx.query<UserRow>(
        `SELECT ${USER_SELECT_COLS} FROM users WHERE id = $1 FOR UPDATE`,
        [user.id]
      );
      const lockedUser = lockedRes.rows[0];
      if (!lockedUser) {
        return {
          kind: "error",
          status: 500,
          code: "internal_error",
          message: "读取账号状态失败",
        };
      }
      if (lockedUser.status !== "active") {
        return {
          kind: "error",
          status: 403,
          code: "account_disabled",
          message: "该账号已被停用，请联系管理员",
        };
      }
      const lockedExp = toDate(lockedUser.expires_at);
      if (lockedExp && lockedExp.getTime() < now.getTime()) {
        return {
          kind: "error",
          status: 403,
          code: "account_expired",
          message: "该账号已过期，请联系管理员续期",
        };
      }

      await tx.query(
        `UPDATE users SET failed_login_attempts = 0, locked_until = NULL, updated_at = NOW() WHERE id = $1`,
        [lockedUser.id]
      );

      const { token: refreshToken, hash: refreshHash } =
        tokens.generateRefreshToken(CLIENT_REFRESH_TOKEN_TTL_SEC, clientType);

      const existingRes = await tx.query<DeviceRow>(
        `SELECT ${DEVICE_SELECT_COLS}
         FROM devices
         WHERE user_id = $1 AND device_fingerprint = $2 AND revoked_at IS NULL
         FOR UPDATE`,
        [lockedUser.id, fp]
      );

      let dev: DeviceRow;
      const existing = existingRes.rows[0];
      if (existing) {
        let tunnelIP = existing.tunnel_ip.trim();
        if (!tunnelIP) {
          tunnelIP = await allocateTunnelIP(tx, lockedUser.id);
        }
        const effectivePubKey = wgPublicKey || existing.wg_public_key;
        const updRes = await tx.query<DeviceRow>(
          `UPDATE devices
           SET device_name = $2, os_version = $3, tunnel_ip = $4,
               wg_public_key = $5, refresh_token_hash = $6, last_seen_at = NOW()
           WHERE id = $1
           RETURNING ${DEVICE_SELECT_COLS}`,
          [existing.id, deviceName, osVersion, tunnelIP, effectivePubKey, refreshHash]
        );
        dev = updRes.rows[0]!;
      } else {
        const countRes = await tx.query<{ cnt: string | number }>(
          `SELECT COUNT(*)::INT AS cnt FROM devices WHERE user_id = $1 AND revoked_at IS NULL`,
          [lockedUser.id]
        );
        const activeCount = Number(countRes.rows[0]?.cnt ?? 0);
        if (activeCount >= Number(lockedUser.max_devices)) {
          return {
            kind: "error",
            status: 403,
            code: "device_quota_exceeded",
            message: `已达到设备数量上限（${activeCount}/${lockedUser.max_devices}），请先移除旧设备后再登录`,
          };
        }
        const tunnelIP = await allocateTunnelIP(tx, lockedUser.id);
        const insRes = await tx.query<DeviceRow>(
          `INSERT INTO devices (user_id, device_fingerprint, device_name, os_version, tunnel_ip, wg_public_key, refresh_token_hash)
           VALUES ($1, $2, $3, $4, $5, $6, $7)
           RETURNING ${DEVICE_SELECT_COLS}`,
          [lockedUser.id, fp, deviceName, osVersion, tunnelIP, wgPublicKey, refreshHash]
        );
        dev = insRes.rows[0]!;
      }

      const { token: accessToken, expiresIn } = tokens.signAccessToken(
        {
          sub: lockedUser.id,
          usr: lockedUser.username,
          adm: false,
          did: dev.id,
          typ: clientType,
        },
        CLIENT_ACCESS_TOKEN_TTL_SEC
      );

      await writeAuditLog(tx, {
        actorUserId: lockedUser.id,
        actorType: "user",
        actorName: lockedUser.username,
        action: "auth.login",
        targetType: "device",
        targetId: dev.id,
        detail: {
          clientType,
          deviceName: dev.device_name,
          osVersion: dev.os_version,
          tunnelIP: dev.tunnel_ip,
        },
      });

      const peerToSync =
        dev.wg_public_key && dev.tunnel_ip
          ? {
              publicKey: dev.wg_public_key,
              allowedIPs: dev.tunnel_ip.includes("/")
                ? dev.tunnel_ip
                : `${dev.tunnel_ip}/32`,
            }
          : undefined;

      return {
        kind: "ok",
        body: {
          accessToken,
          expiresIn,
          refreshToken,
          user: userToSummary(lockedUser),
          device: deviceToView(dev, dev.id),
        },
        peerToSync,
      };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "提交登录会话失败");
  }

  if (outcome.kind === "error") {
    return jsonError(c, outcome.status, outcome.code, outcome.message);
  }

  await pgCacheInvalidateNamespaces(db, [CACHE_NS_BOOTSTRAP]);

  const agent = services.getAgent();
  if (agent.enabled && outcome.peerToSync) {
    scheduleBackground(c, agent.putPeer(outcome.peerToSync));
  }

  return jsonOk(c, outcome.body, 200);
}

// Windows through 1.0.12 sent this OS version, but omitted clientType.
function legacyClientPlatform(osVersion: string): AppReleasePlatform {
  return /^Windows \d+\.\d+\.\d+ \((amd64|arm64)\)$/.test(osVersion) ? "windows" : "macos";
}

export async function handleLogin(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const parsed = await readJsonObject(c, false);
  if (!parsed.ok) {
    return jsonError(c, 400, "bad_request", parsed.error);
  }
  const req = parsed.data;

  const identifier = (getStringField(req, "identifier") ?? "").trim();
  const password = getStringField(req, "password") ?? "";
  if (!identifier || !password) {
    return jsonError(c, 400, "bad_request", "请输入账号和密码");
  }

  const rawClientType = (getStringField(req, "clientType") ?? "").trim();
  const clientType = rawClientType || legacyClientPlatform(getStringField(req, "osVersion") ?? "");
  if (clientType !== "macos" && clientType !== "windows" && clientType !== "web-admin") {
    return jsonError(c, 400, "bad_request", "不支持的客户端类型");
  }

  if (clientType === "web-admin") {
    return handleAdminLogin(c, services, identifier, password);
  }

  let tokens: TokenManager;
  try {
    tokens = services.getTokens();
  } catch {
    return jsonError(c, 500, "internal_error", "认证服务密钥未正确配置");
  }

  return handleClientLogin(c, services, tokens, clientType, req, identifier, password);
}

export async function handleRefresh(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const parsed = await readJsonObject(c, false);
  if (!parsed.ok) {
    return jsonError(c, 400, "bad_request", parsed.error);
  }
  const rawTok = (getStringField(parsed.data, "refreshToken") ?? "").trim();
  if (!rawTok) {
    return jsonError(c, 400, "bad_request", "缺少 refreshToken");
  }

  let tokens: TokenManager;
  try {
    tokens = services.getTokens();
  } catch {
    return jsonError(c, 500, "internal_error", "认证服务密钥未正确配置");
  }

  const validated = tokens.validateRefreshToken(rawTok);
  if (validated.kind === "expired") {
    return jsonError(c, 401, "token_expired", "刷新令牌已过期，请重新登录");
  }
  if (validated.kind === "invalid") {
    return jsonError(c, 401, "unauthorized", "刷新令牌无效");
  }

  const db = services.getDb();
  const now = services.now();

  type RefreshTxOutcome =
    | { kind: "error"; status: 401 | 403 | 500; code: string; message: string }
    | {
        kind: "ok";
        body: {
          accessToken: string;
          expiresIn: number;
          refreshToken: string;
          user: ReturnType<typeof userToSummary>;
          device: ReturnType<typeof deviceToView>;
        };
      };

  let outcome: RefreshTxOutcome;
  try {
    outcome = await db.withTransaction<RefreshTxOutcome>(async (tx) => {
      const devRes = await tx.query<DeviceRow>(
        `SELECT ${DEVICE_SELECT_COLS}
         FROM devices
         WHERE refresh_token_hash = $1 AND revoked_at IS NULL AND refresh_token_hash <> ''
         FOR UPDATE`,
        [validated.value.hash]
      );
      const dev = devRes.rows[0];
      if (!dev) {
        return {
          kind: "error",
          status: 401,
          code: "token_expired",
          message: "设备会话已失效或已被吊销，请重新登录",
        };
      }

      const user = await getUserById(tx, dev.user_id);
      if (!user) {
        return {
          kind: "error",
          status: 401,
          code: "unauthorized",
          message: "账号不存在",
        };
      }
      if (user.status !== "active") {
        return {
          kind: "error",
          status: 403,
          code: "account_disabled",
          message: "该账号已被停用",
        };
      }
      const exp = toDate(user.expires_at);
      if (exp && exp.getTime() < now.getTime()) {
        return {
          kind: "error",
          status: 403,
          code: "account_expired",
          message: "该账号已过期",
        };
      }

      const platform = validated.value.platform === "macos"
        ? legacyClientPlatform(dev.os_version)
        : validated.value.platform;
      const { token: newRefresh, hash: newHash } =
        tokens.generateRefreshToken(CLIENT_REFRESH_TOKEN_TTL_SEC, platform);

      const updRes = await tx.query<{ last_seen_at: Date | string }>(
        `UPDATE devices
         SET refresh_token_hash = $2, last_seen_at = NOW()
         WHERE id = $1
         RETURNING last_seen_at`,
        [dev.id, newHash]
      );
      const updatedDev: DeviceRow = {
        ...dev,
        refresh_token_hash: newHash,
        last_seen_at: updRes.rows[0]?.last_seen_at ?? now,
      };

      const { token: accessToken, expiresIn } = tokens.signAccessToken(
        {
          sub: user.id,
          usr: user.username,
          adm: false,
          did: dev.id,
          typ: platform,
        },
        CLIENT_ACCESS_TOKEN_TTL_SEC
      );

      return {
        kind: "ok",
        body: {
          accessToken,
          expiresIn,
          refreshToken: newRefresh,
          user: userToSummary(user),
          device: deviceToView(updatedDev, updatedDev.id),
        },
      };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "提交刷新会话失败");
  }

  if (outcome.kind === "error") {
    return jsonError(c, outcome.status, outcome.code, outcome.message);
  }
  return jsonOk(c, outcome.body, 200);
}

export async function handleLogout(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const rawToken = extractRawAuthToken(c);
  if (!rawToken) {
    return jsonError(c, 401, "unauthorized", "缺少有效的认证令牌");
  }

  const db = services.getDb();

  // PostgreSQL-backed opaque admin session logout
  if (rawToken.startsWith(ADMIN_SESSION_PREFIX)) {
    const auth = await authenticateAdmin(c, services);
    if (!auth.ok) {
      return auth.response;
    }
    try {
      if (auth.sessionId) {
        await db.query(
          `UPDATE admin_sessions SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL`,
          [auth.sessionId]
        );
      }
      await writeAuditLog(db, {
        actorUserId: auth.admin.id,
        actorType: "admin",
        actorName: auth.admin.username,
        action: "auth.admin_logout",
        targetType: "admin",
        targetId: auth.admin.id,
        detail: auth.sessionId ? { sessionId: auth.sessionId } : {},
      });
    } catch {
      return jsonError(c, 500, "internal_error", "注销管理员会话失败");
    }
    await pgCacheInvalidateNamespaces(db, [CACHE_NS_BOOTSTRAP]);
    const res = jsonOk(c, { ok: true }, 200);
    res.headers.append("Set-Cookie", buildAdminSessionCookie(c, "", 0));
    return res;
  }

  // Legacy JWT path (both web-admin and macos)
  const claimsCheck = verifyJwtToken(c, services, rawToken);
  if (!claimsCheck.ok) {
    return claimsCheck.response;
  }

  if (claimsCheck.claims.typ === "web-admin") {
    const auth = await authenticateAdmin(c, services);
    if (!auth.ok) {
      return auth.response;
    }
    try {
      await writeAuditLog(db, {
        actorUserId: auth.admin.id,
        actorType: "admin",
        actorName: auth.admin.username,
        action: "auth.admin_logout",
        targetType: "admin",
        targetId: auth.admin.id,
      });
    } catch {
      return jsonError(c, 500, "internal_error", "注销管理员会话失败");
    }
    await pgCacheInvalidateNamespaces(db, [CACHE_NS_BOOTSTRAP]);
    const res = jsonOk(c, { ok: true }, 200);
    res.headers.append("Set-Cookie", buildAdminSessionCookie(c, "", 0));
    return res;
  }

  const auth = await authenticateClient(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  try {
    const res = await db.query<{ wg_public_key: string }>(
      `UPDATE devices
       SET revoked_at = NOW(), refresh_token_hash = ''
       WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL
       RETURNING wg_public_key`,
      [auth.device.id, auth.user.id]
    );
    await writeAuditLog(db, {
      actorUserId: auth.user.id,
      actorType: "user",
      actorName: auth.user.username,
      action: "auth.logout",
      targetType: "device",
      targetId: auth.device.id,
    });

    await pgCacheInvalidateNamespaces(db, [CACHE_NS_BOOTSTRAP]);

    const pubKey = res.rows[0]?.wg_public_key ?? "";
    const agent = services.getAgent();
    if (agent.enabled && pubKey) {
      scheduleBackground(c, agent.deletePeer(pubKey));
    }
  } catch {
    return jsonError(c, 500, "internal_error", "注销设备会话失败");
  }

  return jsonOk(c, { ok: true }, 200);
}

const CLIENT_SYNC_MAX_CACHED_YAML_BYTES = 512 * 1024; // 512 KiB

type ClientSyncSubscriptionRow = Pick<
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
>;

async function listClientActiveSubscriptions(
  db: DbPool,
  userId: string
): Promise<ClientSubscriptionView[]> {
  const subRes = await db.query<ClientSyncSubscriptionRow>(
    `SELECT s.id, s.name, s.raw_yaml, s.content_hash,
            s.proxy_count, s.group_count, s.rule_count,
            s.upload_bytes, s.download_bytes, s.total_bytes,
            s.expire_at, s.updated_at
     FROM user_subscriptions us
     JOIN subscriptions s ON s.id = us.subscription_id
     WHERE us.user_id = $1 AND s.status = 'active'
     ORDER BY s.created_at ASC, s.name ASC`,
    [userId]
  );
  return subRes.rows.map((row) => subscriptionToClientView(row));
}

export async function handleClientSync(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateClient(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const db = services.getDb();
  const { claims, user } = auth;
  let device = auth.device;
  const platform = parseReleasePlatform(c.req.query("platform") ?? claims.typ);
  if (!platform || platform !== claims.typ) {
    return jsonError(c, 400, "bad_request", "同步平台与当前登录客户端不匹配");
  }

  try {
    const seenRes = await db.query<{ last_seen_at: Date | string }>(
      `UPDATE devices SET last_seen_at = NOW() WHERE id = $1 RETURNING last_seen_at`,
      [device.id]
    );
    if (seenRes.rows[0]?.last_seen_at) {
      device = { ...device, last_seen_at: seenRes.rows[0].last_seen_at };
    }

    const syncVersion = Number(user.sync_version);
    const cacheKey = clientSyncCacheKey(user.id, syncVersion);
    interface CachedClientSyncPayload {
      nodes: ClientNodeView[];
      subscriptions?: ClientSubscriptionView[];
      subscriptionsOmitted?: boolean;
    }
    const cachedSync = await pgCacheGet<CachedClientSyncPayload>(db, cacheKey);
    const periodMonth = currentPeriodMonth(services.now());

    let baseNodes: ClientNodeView[];
    let subscriptions: ClientSubscriptionView[];
    let cacheHeader: "HIT" | "MISS";

    if (
      cachedSync.hit &&
      cachedSync.value &&
      !Array.isArray(cachedSync.value) &&
      Array.isArray(cachedSync.value.nodes) &&
      (Array.isArray(cachedSync.value.subscriptions) ||
        cachedSync.value.subscriptionsOmitted === true)
    ) {
      baseNodes = cachedSync.value.nodes;
      subscriptions = cachedSync.value.subscriptionsOmitted
        ? await listClientActiveSubscriptions(db, user.id)
        : cachedSync.value.subscriptions!;
      cacheHeader = "HIT";
    } else {
      const [nodeRes, fetchedSubscriptions] = await Promise.all([
        db.query<NodeRow & { is_default: boolean }>(
          `SELECT n.id, n.name, n.region_code, n.server_label, n.exit_ip, n.status, n.latency_ms,
                  n.protocols, n.wireguard_config, n.extra_proxies_yaml, n.protocol_type,
                  n.endpoint_host, n.endpoint_port, n.relay_json, n.sort_order, n.monthly_quota_bytes,
                  n.created_at, n.updated_at,
                  un.is_default
           FROM user_nodes un
           JOIN nodes n ON n.id = un.node_id
           WHERE un.user_id = $1 AND n.status <> 'offline'
           ORDER BY un.is_default DESC, n.sort_order ASC, n.name ASC`,
          [user.id]
        ),
        listClientActiveSubscriptions(db, user.id),
      ]);

      baseNodes = nodeRes.rows.map((row) =>
        nodeToClientView(row, Boolean(row.is_default), undefined, periodMonth)
      );
      subscriptions = fetchedSubscriptions;

      const encoder = new TextEncoder();
      let totalYamlBytes = 0;
      for (const sub of subscriptions) {
        totalYamlBytes += encoder.encode(sub.rawYaml).byteLength;
      }

      const cachePayload: CachedClientSyncPayload =
        totalYamlBytes > CLIENT_SYNC_MAX_CACHED_YAML_BYTES
          ? { nodes: baseNodes, subscriptionsOmitted: true }
          : { nodes: baseNodes, subscriptions };

      await pgCacheSet(
        db,
        cacheKey,
        CACHE_NS_CLIENT_SYNC,
        cachePayload,
        CACHE_TTL_CLIENT_SYNC_SEC
      );
      cacheHeader = "MISS";
    }

    const [
      activeDevices,
      userMonthly,
      deviceTrafficMap,
      nodeTrafficMap,
      releaseRes,
    ] = await Promise.all([
      listUserActiveDevices(db, user.id),
      getUserMonthlyTraffic(db, user.id, periodMonth),
      getUserDeviceMonthlyTrafficMap(db, user.id, periodMonth),
      getNodesMonthlyTrafficMap(
        db,
        periodMonth,
        baseNodes.map((n) => n.id)
      ),
      getActiveAppRelease(db, platform),
    ]);

    const nodes: ClientNodeView[] = baseNodes.map((n) => {
      const quota = resolveNodeQuotaBytes(n.monthlyQuotaBytes);
      const t = nodeTrafficMap.get(n.id);
      return {
        ...n,
        monthlyQuotaBytes: quota,
        monthlyTraffic: makeNodeTrafficSummary(
          periodMonth,
          t?.rxBytes ?? 0,
          t?.txBytes ?? 0,
          quota
        ),
      };
    });

    const zeroTraffic = makeTrafficTotals(periodMonth, 0, 0);
    const deviceViews = activeDevices.map((d) =>
      deviceToView(d, claims.did ?? "", deviceTrafficMap.get(d.id) ?? zeroTraffic)
    );

    c.header("X-YG-Cache", cacheHeader);
    return jsonOk(
      c,
      {
        user: userToSummary(user, userMonthly),
        device: deviceToView(
          device,
          device.id,
          deviceTrafficMap.get(device.id) ?? zeroTraffic
        ),
        periodMonth,
        monthlyTraffic: userMonthly,
        syncVersion,
        syncedAt: formatRFC3339(services.now()),
        nodes,
        subscriptions,
        devices: deviceViews,
        latestRelease: releaseRes.release,
      },
      200
    );
  } catch {
    return jsonError(c, 500, "internal_error", "同步节点列表失败");
  }
}

export async function handleClientUpdateProfile(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateClient(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const parsed = await readJsonObject(c, false);
  if (!parsed.ok) {
    return jsonError(c, 400, "bad_request", parsed.error);
  }
  const req = parsed.data;

  const hasUsername =
    Object.prototype.hasOwnProperty.call(req, "username") &&
    req["username"] !== undefined;
  const hasAvatarId =
    Object.prototype.hasOwnProperty.call(req, "avatarId") &&
    req["avatarId"] !== undefined;

  if (!hasUsername && !hasAvatarId) {
    return jsonError(c, 400, "bad_request", "请至少提供用户名或头像中的一项");
  }

  let nextUsername: string | undefined;
  if (hasUsername) {
    if (typeof req["username"] !== "string") {
      return jsonError(
        c,
        400,
        "bad_request",
        "用户名须为 2–64 位字母、数字、点、下划线、@ 或连字符"
      );
    }
    const trimmed = req["username"].trim();
    if (!isValidUsername(trimmed)) {
      return jsonError(
        c,
        400,
        "bad_request",
        "用户名须为 2–64 位字母、数字、点、下划线、@ 或连字符"
      );
    }
    nextUsername = trimmed;
  }

  let nextAvatarId: string | undefined;
  if (hasAvatarId) {
    if (typeof req["avatarId"] !== "string") {
      return jsonError(
        c,
        400,
        "bad_request",
        "无效的头像编号，仅支持内置头像 A01–A30 或留空"
      );
    }
    const trimmed = req["avatarId"].trim();
    if (!isValidAvatarId(trimmed)) {
      return jsonError(
        c,
        400,
        "bad_request",
        "无效的头像编号，仅支持内置头像 A01–A30 或留空"
      );
    }
    nextAvatarId = trimmed;
  }

  const db = services.getDb();
  const userId = auth.user.id;

  type UpdateProfileOutcome =
    | { kind: "error"; status: 404 | 409; code: string; message: string }
    | { kind: "ok"; user: UserRow };

  let outcome: UpdateProfileOutcome;
  try {
    outcome = await db.withTransaction<UpdateProfileOutcome>(async (tx) => {
      const curRes = await tx.query<UserRow>(
        `SELECT ${USER_SELECT_COLS} FROM users WHERE id = $1 FOR UPDATE`,
        [userId]
      );
      const cur = curRes.rows[0];
      if (!cur) {
        return {
          kind: "error",
          status: 404,
          code: "not_found",
          message: "账号不存在",
        };
      }

      const finalUsername = nextUsername !== undefined ? nextUsername : cur.username;
      const finalAvatarId =
        nextAvatarId !== undefined ? nextAvatarId : (cur.avatar_id ?? "");
      const changedFields: string[] = [];
      if (finalUsername !== cur.username) {
        changedFields.push("username");
      }
      if (finalAvatarId !== (cur.avatar_id ?? "")) {
        changedFields.push("avatarId");
      }

      let updated: UserRow;
      try {
        const updRes = await tx.query<UserRow>(
          `UPDATE users
           SET username = $2, avatar_id = $3, updated_at = NOW()
           WHERE id = $1
           RETURNING ${USER_SELECT_COLS}`,
          [userId, finalUsername, finalAvatarId]
        );
        updated = updRes.rows[0]!;
      } catch (err) {
        if (isUniqueViolation(err)) {
          return {
            kind: "error",
            status: 409,
            code: "conflict",
            message: "用户名已被其他账号占用",
          };
        }
        throw err;
      }

      await writeAuditLog(tx, {
        actorUserId: updated.id,
        actorType: "user",
        actorName: updated.username,
        action: "client.profile_updated",
        targetType: "user",
        targetId: updated.id,
        detail: {
          changedFields,
          username: updated.username,
          avatarId: updated.avatar_id ?? "",
        },
      });

      return { kind: "ok", user: updated };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "更新个人资料失败");
  }

  if (outcome.kind === "error") {
    return jsonError(c, outcome.status, outcome.code, outcome.message);
  }

  await pgCacheInvalidateNamespaces(db, [CACHE_NS_BOOTSTRAP]);

  try {
    const periodMonth = currentPeriodMonth(services.now());
    const monthlyTraffic = await getUserMonthlyTraffic(
      db,
      outcome.user.id,
      periodMonth
    );
    return jsonOk(c, { user: userToSummary(outcome.user, monthlyTraffic) }, 200);
  } catch {
    return jsonOk(c, { user: userToSummary(outcome.user) }, 200);
  }
}

export async function handleClientChangePassword(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateClient(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const parsed = await readJsonObject(c, false);
  if (!parsed.ok) {
    return jsonError(c, 400, "bad_request", parsed.error);
  }
  const req = parsed.data;

  const currentPassword = getStringField(req, "currentPassword") ?? "";
  const newPassword = getStringField(req, "newPassword") ?? "";
  if (!currentPassword) {
    return jsonError(c, 400, "bad_request", "请输入当前密码");
  }
  if (newPassword.length < 6) {
    return jsonError(c, 400, "bad_request", "新密码长度至少需要 6 位");
  }

  const passwordValid = await verifyPassword(
    currentPassword,
    auth.user.password_hash
  );
  if (!passwordValid) {
    return jsonError(c, 401, "invalid_credentials", "当前密码不正确");
  }

  let newHash: string;
  try {
    newHash = await hashPassword(newPassword);
  } catch {
    return jsonError(c, 500, "internal_error", "密码加密失败");
  }

  const db = services.getDb();
  const periodMonth = currentPeriodMonth(services.now());

  type ChangePwOutcome =
    | { kind: "error"; status: 401; code: string; message: string }
    | {
        kind: "ok";
        revokedOtherDevices: number;
        revokedPubKeys: string[];
        devices: DeviceView[];
      };

  let outcome: ChangePwOutcome;
  try {
    outcome = await db.withTransaction<ChangePwOutcome>(async (tx) => {
      const curRes = await tx.query<UserRow>(
        `SELECT ${USER_SELECT_COLS} FROM users WHERE id = $1 FOR UPDATE`,
        [auth.user.id]
      );
      const cur = curRes.rows[0];
      if (!cur || cur.password_hash !== auth.user.password_hash) {
        return {
          kind: "error",
          status: 401,
          code: "invalid_credentials",
          message: "当前密码已变更，请重试",
        };
      }

      await tx.query(
        `UPDATE users
         SET password_hash = $2, failed_login_attempts = 0, locked_until = NULL, updated_at = NOW()
         WHERE id = $1`,
        [auth.user.id, newHash]
      );

      const revRes = await tx.query<{ wg_public_key: string }>(
        `UPDATE devices
         SET revoked_at = NOW(), refresh_token_hash = ''
         WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL
         RETURNING wg_public_key`,
        [auth.user.id, auth.device.id]
      );
      const revokedOtherDevices = revRes.rowCount;
      const revokedPubKeys = revRes.rows
        .map((r) => r.wg_public_key)
        .filter((pk): pk is string => Boolean(pk));

      await writeAuditLog(tx, {
        actorUserId: auth.user.id,
        actorType: "user",
        actorName: cur.username,
        action: "client.password_changed",
        targetType: "user",
        targetId: auth.user.id,
        detail: {
          currentDeviceId: auth.device.id,
          revokedOtherDevices,
        },
      });

      const [activeDevices, devTrafficMap] = await Promise.all([
        listUserActiveDevices(tx, auth.user.id),
        getUserDeviceMonthlyTrafficMap(tx, auth.user.id, periodMonth),
      ]);
      const zeroTraffic = makeTrafficTotals(periodMonth, 0, 0);
      const devices = activeDevices.map((d) =>
        deviceToView(d, auth.device.id, devTrafficMap.get(d.id) ?? zeroTraffic)
      );

      return {
        kind: "ok",
        revokedOtherDevices,
        revokedPubKeys,
        devices,
      };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "修改密码失败");
  }

  if (outcome.kind === "error") {
    return jsonError(c, outcome.status, outcome.code, outcome.message);
  }

  await pgCacheInvalidateNamespaces(db, [CACHE_NS_BOOTSTRAP]);

  const agent = services.getAgent();
  if (agent.enabled && outcome.revokedPubKeys.length > 0) {
    for (const pk of outcome.revokedPubKeys) {
      scheduleBackground(c, agent.deletePeer(pk));
    }
  }

  return jsonOk(
    c,
    {
      ok: true,
      revokedOtherDevices: outcome.revokedOtherDevices,
      devices: outcome.devices,
    },
    200
  );
}

function parseTrafficDelta(raw: unknown): number | null {
  if (
    typeof raw !== "number" ||
    !Number.isSafeInteger(raw) ||
    raw < 0 ||
    raw > MAX_TRAFFIC_DELTA_BYTES
  ) {
    return null;
  }
  return raw;
}

export async function handleClientReportTraffic(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateClient(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const parsed = await readJsonObject(c, false);
  if (!parsed.ok) {
    return jsonError(c, 400, "bad_request", parsed.error);
  }
  const req = parsed.data;

  const nodeId = (getStringField(req, "nodeId") ?? "").trim();
  const nodeIdErr = validateNodeId(nodeId);
  if (nodeIdErr) {
    return jsonError(c, 400, "bad_request", nodeIdErr);
  }

  const rxDelta = parseTrafficDelta(req["rxDelta"]);
  const txDelta = parseTrafficDelta(req["txDelta"]);
  if (rxDelta === null || txDelta === null) {
    return jsonError(
      c,
      400,
      "bad_request",
      "流量增量（rxDelta / txDelta）须为 0 至 500 GB 之间的非负整数"
    );
  }

  const db = services.getDb();
  const periodMonth = currentPeriodMonth(services.now());

  try {
    const authNodeRes = await db.query<{
      id: string;
      monthly_quota_bytes: number | string;
    }>(
      `SELECT n.id, n.monthly_quota_bytes
       FROM user_nodes un
       JOIN nodes n ON n.id = un.node_id
       WHERE un.user_id = $1 AND un.node_id = $2`,
      [auth.user.id, nodeId]
    );
    const authNode = authNodeRes.rows[0];
    if (!authNode) {
      return jsonError(c, 403, "forbidden", "当前账号未授权使用该节点");
    }

    const monthlyQuotaBytes = resolveNodeQuotaBytes(
      authNode.monthly_quota_bytes
    );

    if (rxDelta > 0 || txDelta > 0) {
      await db.withTransaction(async (tx) => {
        await recordMonthlyTrafficDelta(tx, {
          periodMonth,
          nodeId,
          userId: auth.user.id,
          deviceId: auth.device.id,
          rxDelta,
          txDelta,
        });
        await tx.query(`UPDATE devices SET last_seen_at = NOW() WHERE id = $1`, [
          auth.device.id,
        ]);
      });
      await pgCacheInvalidateNamespaces(db, [CACHE_NS_BOOTSTRAP]);
    }

    const [userMonthly, nodeMonthly] = await Promise.all([
      getUserMonthlyTraffic(db, auth.user.id, periodMonth),
      getNodeMonthlyTraffic(db, nodeId, periodMonth, monthlyQuotaBytes),
    ]);

    return jsonOk(
      c,
      {
        ok: true,
        periodMonth,
        userMonthly,
        nodeMonthly,
      },
      200
    );
  } catch {
    return jsonError(c, 500, "internal_error", "上报流量数据失败");
  }
}

export async function handleClientRevokeDevice(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateClient(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const deviceId = (c.req.param("id") ?? "").trim();
  if (!isValidUUID(deviceId)) {
    return jsonError(c, 400, "bad_request", "无效的设备 ID");
  }

  const db = services.getDb();
  const { user } = auth;

  try {
    const res = await db.query<{ wg_public_key: string }>(
      `UPDATE devices
       SET revoked_at = NOW(), refresh_token_hash = ''
       WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL
       RETURNING wg_public_key`,
      [deviceId, user.id]
    );
    if (res.rowCount === 0) {
      return jsonError(c, 404, "not_found", "未找到可吊销的设备");
    }

    await writeAuditLog(db, {
      actorUserId: user.id,
      actorType: "user",
      actorName: user.username,
      action: "client.device_revoked",
      targetType: "device",
      targetId: deviceId,
    });

    await pgCacheInvalidateNamespaces(db, [CACHE_NS_BOOTSTRAP]);

    const pubKey = res.rows[0]?.wg_public_key ?? "";
    const agent = services.getAgent();
    if (agent.enabled && pubKey) {
      scheduleBackground(c, agent.deletePeer(pubKey));
    }

    return jsonOk(c, { ok: true }, 200);
  } catch {
    return jsonError(c, 500, "internal_error", "吊销设备失败");
  }
}
