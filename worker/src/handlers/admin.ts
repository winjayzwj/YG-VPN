import type { Context } from "hono";
import {
  constantTimeSecretEqual,
  generateRandomPassword,
  hashPassword,
  randomHex,
} from "../crypto.js";
import {
  ADMIN_SELECT_COLS,
  CACHE_KEY_BOOTSTRAP,
  CACHE_NS_BOOTSTRAP,
  CACHE_NS_CLIENT_SYNC,
  CACHE_NS_NODE_PROBE,
  CACHE_TTL_BOOTSTRAP_SEC,
  CACHE_TTL_NODE_PROBE_SEC,
  DEVICE_SELECT_COLS,
  NODE_SELECT_COLS,
  USER_SELECT_COLS,
  adminToCurrentUser,
  adminToView,
  auditRowToView,
  buildAdminAccountView,
  deviceToView,
  isUniqueViolation,
  listUserNodeBindings,
  nodeProbeCacheKey,
  nodeToAdminView,
  pgCacheDeleteKey,
  pgCacheGet,
  pgCacheInvalidateNamespaces,
  pgCachePurgeExpired,
  pgCacheSet,
  verifyNodesExist,
  writeAuditLog,
} from "../db.js";
import {
  getBooleanField,
  getIntField,
  getStringArrayField,
  getStringField,
  jsonError,
  jsonOk,
  readJsonObject,
  scheduleBackground,
} from "../http.js";
import type {
  AdminAccountView,
  AdminNodeView,
  AdminRow,
  AdminSessionView,
  AdminView,
  AuditLogRow,
  CacheNamespaceStat,
  CacheStatsView,
  DeviceRow,
  DeviceView,
  NodeProbeCachePayload,
  NodeRow,
  RelayConfig,
  UserRow,
  WorkerEnv,
} from "../types.js";
import {
  cleanProtocols,
  dedupeStrings,
  extractExtraProxyMeta,
  extractWGAddressIPv4,
  extractWGEndpoint,
  formatRFC3339,
  formatRFC3339Nullable,
  inferProtocols,
  isValidEmail,
  isValidUUID,
  isValidUsername,
  normalizeRegionCode,
  parseOptionalTime,
  parseRelayJson,
  slugifyNodeId,
  stripBom,
  trimOptionalString,
  validateExtraProxiesYAML,
  validateNodeId,
  validateRelayConfig,
  validateWireGuardConfig,
} from "../validation.js";
import {
  authenticateAdmin,
  buildAdminSessionCookie,
  type RuntimeServices,
} from "./auth-client.js";

interface CachedBootstrapPayload {
  admins: AdminView[];
  nodes: AdminNodeView[];
  accounts: AdminAccountView[];
  stats: {
    totalAccounts: number;
    totalAdmins: number;
    totalNodes: number;
    onlineNodes: number;
    maintenanceNodes: number;
    offlineNodes: number;
    totalDevices: number;
  };
}

function parseRelayInput(raw: unknown): RelayConfig | null | "invalid" {
  if (raw === undefined || raw === null) {
    return null;
  }
  if (typeof raw !== "object" || Array.isArray(raw)) {
    return "invalid";
  }
  const obj = raw as Record<string, unknown>;
  const host = typeof obj["host"] === "string" ? obj["host"] : "";
  const user = typeof obj["user"] === "string" ? obj["user"] : "";
  const relay: RelayConfig = { host, user };
  if (obj["port"] !== undefined && obj["port"] !== null) {
    if (typeof obj["port"] !== "number" || !Number.isInteger(obj["port"])) {
      return "invalid";
    }
    relay.port = obj["port"];
  }
  if (obj["identityFile"] !== undefined && obj["identityFile"] !== null) {
    if (typeof obj["identityFile"] !== "string") {
      return "invalid";
    }
    relay.identityFile = obj["identityFile"];
  }
  if (obj["knownHostsFile"] !== undefined && obj["knownHostsFile"] !== null) {
    if (typeof obj["knownHostsFile"] !== "string") {
      return "invalid";
    }
    relay.knownHostsFile = obj["knownHostsFile"];
  }
  return relay;
}

/**
 * POST /api/v1/admin/bootstrap-init
 * Idempotently creates the very first admin account ONLY when `admins` is empty
 * and the caller provides the matching ADMIN_BOOTSTRAP_TOKEN.
 */
export async function handleAdminBootstrapInit(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const configuredToken = (c.env.ADMIN_BOOTSTRAP_TOKEN ?? "").trim();
  if (configuredToken.length < 16) {
    return jsonError(
      c,
      403,
      "forbidden",
      "未启用初始化接口，请先配置至少 16 位的 ADMIN_BOOTSTRAP_TOKEN 或直接复用已有管理员账号"
    );
  }

  const parsed = await readJsonObject(c, true);
  if (!parsed.ok) {
    return jsonError(c, 400, "bad_request", parsed.error);
  }
  const req = parsed.data;

  const providedToken = (
    c.req.header("X-Bootstrap-Token") ??
    getStringField(req, "bootstrapToken") ??
    ""
  ).trim();
  if (!providedToken || !constantTimeSecretEqual(providedToken, configuredToken)) {
    return jsonError(c, 401, "unauthorized", "初始化令牌无效");
  }

  const username = (
    getStringField(req, "username") ??
    c.env.ADMIN_BOOTSTRAP_USER ??
    "admin"
  ).trim();
  const email = (
    getStringField(req, "email") ??
    c.env.ADMIN_BOOTSTRAP_EMAIL ??
    "admin@ygvpn.local"
  ).trim();
  const password =
    getStringField(req, "password") ?? c.env.ADMIN_BOOTSTRAP_PASSWORD ?? "";

  if (!isValidUsername(username)) {
    return jsonError(
      c,
      400,
      "bad_request",
      "用户名须为 2–64 位字母、数字、点、下划线、@ 或连字符"
    );
  }
  if (!isValidEmail(email)) {
    return jsonError(c, 400, "bad_request", "请提供有效的邮箱地址");
  }
  if (password.length < 6) {
    return jsonError(
      c,
      400,
      "bad_request",
      "管理员密码长度至少需要 6 位（可通过请求体或 ADMIN_BOOTSTRAP_PASSWORD 提供）"
    );
  }

  const passwordHash = await hashPassword(password);
  const db = services.getDb();

  type BootstrapOutcome =
    | { kind: "already_initialized" }
    | { kind: "created"; admin: AdminRow };

  let outcome: BootstrapOutcome;
  try {
    outcome = await db.withTransaction<BootstrapOutcome>(async (tx) => {
      const countRes = await tx.query<{ cnt: string | number }>(
        `SELECT COUNT(*)::INT AS cnt FROM admins`
      );
      if (Number(countRes.rows[0]?.cnt ?? 0) > 0) {
        return { kind: "already_initialized" };
      }

      const insRes = await tx.query<AdminRow>(
        `INSERT INTO admins (username, email, role, status, password_hash)
         VALUES ($1, $2, '管理员', 'active', $3)
         RETURNING ${ADMIN_SELECT_COLS}`,
        [username, email, passwordHash]
      );
      const created = insRes.rows[0]!;
      await writeAuditLog(tx, {
        actorUserId: created.id,
        actorType: "admin",
        actorName: created.username,
        action: "admin.bootstrap_initialized",
        targetType: "admin",
        targetId: created.id,
        detail: { username: created.username, email: created.email },
      });
      return { kind: "created", admin: created };
    });
  } catch (err) {
    if (isUniqueViolation(err)) {
      return jsonError(c, 409, "already_initialized", "系统已完成初始化");
    }
    return jsonError(c, 500, "internal_error", "初始化首位管理员失败");
  }

  if (outcome.kind === "already_initialized") {
    return jsonError(
      c,
      409,
      "already_initialized",
      "系统已存在管理员账号，禁止重复执行首次初始化"
    );
  }

  await pgCacheInvalidateNamespaces(db, [CACHE_NS_BOOTSTRAP]);

  return jsonOk(
    c,
    {
      ok: true,
      admin: adminToView(outcome.admin),
      user: adminToCurrentUser(outcome.admin),
    },
    201
  );
}

// GET /api/v1/admin/bootstrap
export async function handleAdminBootstrap(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const db = services.getDb();
  const bypassCache =
    c.req.query("refresh") === "1" || c.req.query("nocache") === "1";

  if (!bypassCache) {
    const cached = await pgCacheGet<CachedBootstrapPayload>(
      db,
      CACHE_KEY_BOOTSTRAP
    );
    if (
      cached.hit &&
      cached.value &&
      Array.isArray(cached.value.nodes) &&
      Array.isArray(cached.value.admins) &&
      Array.isArray(cached.value.accounts)
    ) {
      c.header("X-YG-Cache", "HIT");
      return jsonOk(
        c,
        {
          currentUser: adminToCurrentUser(auth.admin),
          admins: cached.value.admins,
          nodes: cached.value.nodes,
          accounts: cached.value.accounts,
          stats: cached.value.stats,
        },
        200
      );
    }
  }

  try {
    const [nodeRes, adminRes, userRes, bindRes, devRes] = await Promise.all([
      db.query<NodeRow & { assigned_count: number | string }>(
        `SELECT n.id, n.name, n.region_code, n.server_label, n.exit_ip, n.status, n.latency_ms,
                n.protocols, n.wireguard_config, n.extra_proxies_yaml, n.protocol_type,
                n.endpoint_host, n.endpoint_port, n.relay_json, n.sort_order, n.created_at, n.updated_at,
                COALESCE(cnt.assigned_count, 0) AS assigned_count
         FROM nodes n
         LEFT JOIN (
           SELECT node_id, COUNT(*)::INT AS assigned_count
           FROM user_nodes
           GROUP BY node_id
         ) cnt ON cnt.node_id = n.id
         ORDER BY n.sort_order ASC, n.name ASC`
      ),
      db.query<AdminRow>(
        `SELECT ${ADMIN_SELECT_COLS} FROM admins ORDER BY created_at ASC`
      ),
      db.query<UserRow>(
        `SELECT ${USER_SELECT_COLS} FROM users ORDER BY created_at ASC`
      ),
      db.query<{ user_id: string; node_id: string; is_default: boolean }>(
        `SELECT un.user_id, un.node_id, un.is_default
         FROM user_nodes un
         JOIN nodes n ON n.id = un.node_id
         ORDER BY un.is_default DESC, n.sort_order ASC, n.name ASC`
      ),
      db.query<DeviceRow>(
        `SELECT ${DEVICE_SELECT_COLS}
         FROM devices
         WHERE revoked_at IS NULL
         ORDER BY last_seen_at DESC, created_at DESC`
      ),
    ]);

    const nodes: AdminNodeView[] = [];
    let onlineNodes = 0;
    let maintenanceNodes = 0;
    let offlineNodes = 0;
    for (const row of nodeRes.rows) {
      if (row.status === "online") {
        onlineNodes += 1;
      } else if (row.status === "maintenance") {
        maintenanceNodes += 1;
      } else if (row.status === "offline") {
        offlineNodes += 1;
      }
      nodes.push(nodeToAdminView(row, Number(row.assigned_count ?? 0)));
    }

    const admins: AdminView[] = adminRes.rows.map(adminToView);

    const nodeBindings = new Map<string, string[]>();
    const defaultNodes = new Map<string, string>();
    for (const b of bindRes.rows) {
      const list = nodeBindings.get(b.user_id) ?? [];
      list.push(b.node_id);
      nodeBindings.set(b.user_id, list);
      if (b.is_default && !defaultNodes.has(b.user_id)) {
        defaultNodes.set(b.user_id, b.node_id);
      }
    }

    const devicesByUser = new Map<string, DeviceView[]>();
    let totalDevices = 0;
    for (const d of devRes.rows) {
      totalDevices += 1;
      const list = devicesByUser.get(d.user_id) ?? [];
      list.push(deviceToView(d, ""));
      devicesByUser.set(d.user_id, list);
    }

    const accounts: AdminAccountView[] = userRes.rows.map((u) => ({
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
      nodeIds: nodeBindings.get(u.id) ?? [],
      defaultNodeId: defaultNodes.get(u.id) ?? null,
      devices: devicesByUser.get(u.id) ?? [],
    }));

    const payload: CachedBootstrapPayload = {
      admins,
      nodes,
      accounts,
      stats: {
        totalAccounts: accounts.length,
        totalAdmins: admins.length,
        totalNodes: nodes.length,
        onlineNodes,
        maintenanceNodes,
        offlineNodes,
        totalDevices,
      },
    };

    await Promise.all([
      pgCacheSet(
        db,
        CACHE_KEY_BOOTSTRAP,
        CACHE_NS_BOOTSTRAP,
        payload,
        CACHE_TTL_BOOTSTRAP_SEC
      ),
      pgCachePurgeExpired(db),
    ]);

    c.header("X-YG-Cache", "MISS");
    return jsonOk(
      c,
      {
        currentUser: adminToCurrentUser(auth.admin),
        ...payload,
      },
      200
    );
  } catch {
    return jsonError(c, 500, "internal_error", "加载管理后台数据失败");
  }
}

// GET /api/v1/admin/admins
export async function handleAdminListAdmins(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const db = services.getDb();
  try {
    const res = await db.query<AdminRow>(
      `SELECT ${ADMIN_SELECT_COLS} FROM admins ORDER BY created_at ASC`
    );
    return jsonOk(c, { admins: res.rows.map(adminToView) }, 200);
  } catch {
    return jsonError(c, 500, "internal_error", "查询管理员列表失败");
  }
}

// POST /api/v1/admin/admins
export async function handleAdminCreateAdmin(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const parsed = await readJsonObject(c, false);
  if (!parsed.ok) {
    return jsonError(c, 400, "bad_request", parsed.error);
  }
  const req = parsed.data;

  const username = (getStringField(req, "username") ?? "").trim();
  const email = (getStringField(req, "email") ?? "").trim();
  if (!isValidUsername(username)) {
    return jsonError(
      c,
      400,
      "bad_request",
      "用户名须为 2–64 位字母、数字、点、下划线、@ 或连字符"
    );
  }
  if (!isValidEmail(email)) {
    return jsonError(c, 400, "bad_request", "请提供有效的邮箱地址");
  }

  const role = (getStringField(req, "role") ?? "").trim() || "管理员";

  let rawPassword = getStringField(req, "password") ?? "";
  let generatedPassword = "";
  if (rawPassword.trim() === "") {
    generatedPassword = generateRandomPassword(14);
    rawPassword = generatedPassword;
  } else if (rawPassword.length < 6) {
    return jsonError(c, 400, "bad_request", "密码长度至少需要 6 位");
  }

  let pwHash: string;
  try {
    pwHash = await hashPassword(rawPassword);
  } catch {
    return jsonError(c, 500, "internal_error", "密码加密失败");
  }

  const db = services.getDb();
  const currentAdmin = auth.admin;

  type CreateAdminOutcome =
    | { kind: "conflict"; message: string }
    | { kind: "ok"; admin: AdminView };

  let outcome: CreateAdminOutcome;
  try {
    outcome = await db.withTransaction<CreateAdminOutcome>(async (tx) => {
      let created: AdminRow;
      try {
        const insRes = await tx.query<AdminRow>(
          `INSERT INTO admins (username, email, role, status, password_hash)
           VALUES ($1, $2, $3, 'active', $4)
           RETURNING ${ADMIN_SELECT_COLS}`,
          [username, email, role, pwHash]
        );
        created = insRes.rows[0]!;
      } catch (err) {
        if (isUniqueViolation(err)) {
          return { kind: "conflict", message: "管理员用户名或邮箱已存在" };
        }
        throw err;
      }

      await writeAuditLog(tx, {
        actorUserId: currentAdmin.id,
        actorType: "admin",
        actorName: currentAdmin.username,
        action: "admin.admin_created",
        targetType: "admin",
        targetId: created.id,
        detail: {
          username: created.username,
          email: created.email,
          role: created.role,
        },
      });

      return { kind: "ok", admin: adminToView(created) };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "创建管理员失败");
  }

  if (outcome.kind === "conflict") {
    return jsonError(c, 409, "conflict", outcome.message);
  }

  await pgCacheInvalidateNamespaces(db, [CACHE_NS_BOOTSTRAP]);

  return jsonOk(
    c,
    {
      admin: outcome.admin,
      generatedPassword,
    },
    201
  );
}

// PATCH /api/v1/admin/admins/:id
export async function handleAdminUpdateAdmin(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const targetId = (c.req.param("id") ?? "").trim();
  if (!isValidUUID(targetId)) {
    return jsonError(c, 400, "bad_request", "无效的管理员 ID");
  }

  const parsed = await readJsonObject(c, false);
  if (!parsed.ok) {
    return jsonError(c, 400, "bad_request", parsed.error);
  }
  const req = parsed.data;
  const currentAdmin = auth.admin;
  const db = services.getDb();

  let preHashedPassword: string | null = null;
  const rawPw = getStringField(req, "password");
  if (rawPw !== undefined && rawPw !== "") {
    if (rawPw.length < 6) {
      return jsonError(c, 400, "bad_request", "新密码长度至少需要 6 位");
    }
    try {
      preHashedPassword = await hashPassword(rawPw);
    } catch {
      return jsonError(c, 500, "internal_error", "密码加密失败");
    }
  }

  type UpdateAdminOutcome =
    | { kind: "error"; status: 400 | 404 | 409; code: string; message: string }
    | { kind: "ok"; admin: AdminView };

  let outcome: UpdateAdminOutcome;
  try {
    outcome = await db.withTransaction<UpdateAdminOutcome>(async (tx) => {
      const reqStatusRaw = getStringField(req, "status");
      const wantsDisable = reqStatusRaw !== undefined && reqStatusRaw.trim() === "disabled";
      let activeAdminIds: string[] | null = null;
      if (wantsDisable) {
        const activeRes = await tx.query<{ id: string }>(
          `SELECT id FROM admins WHERE status = 'active' ORDER BY id ASC FOR UPDATE`
        );
        activeAdminIds = activeRes.rows.map((r) => r.id);
      }

      const curRes = await tx.query<AdminRow>(
        `SELECT ${ADMIN_SELECT_COLS} FROM admins WHERE id = $1 FOR UPDATE`,
        [targetId]
      );
      const cur = curRes.rows[0];
      if (!cur) {
        return {
          kind: "error",
          status: 404,
          code: "not_found",
          message: "管理员不存在",
        };
      }

      let username = cur.username;
      let email = cur.email;
      let role = cur.role;
      let status: "active" | "disabled" = cur.status;
      let passwordHash = cur.password_hash;
      let failedAttempts = Number(cur.failed_login_attempts);
      let lockedUntil: Date | string | null = cur.locked_until;
      const changedFields: string[] = [];

      const reqUsername = getStringField(req, "username");
      if (reqUsername !== undefined) {
        const v = reqUsername.trim();
        if (!isValidUsername(v)) {
          return {
            kind: "error",
            status: 400,
            code: "bad_request",
            message: "用户名须为 2–64 位字母、数字、点、下划线、@ 或连字符",
          };
        }
        if (v !== username) {
          username = v;
          changedFields.push("username");
        }
      }

      const reqEmail = getStringField(req, "email");
      if (reqEmail !== undefined) {
        const v = reqEmail.trim();
        if (!isValidEmail(v)) {
          return {
            kind: "error",
            status: 400,
            code: "bad_request",
            message: "请提供有效的邮箱地址",
          };
        }
        if (v !== email) {
          email = v;
          changedFields.push("email");
        }
      }

      const reqRole = getStringField(req, "role");
      if (reqRole !== undefined) {
        const v = reqRole.trim();
        if (v && v !== role) {
          role = v;
          changedFields.push("role");
        }
      }

      if (reqStatusRaw !== undefined) {
        const v = reqStatusRaw.trim();
        if (v !== "active" && v !== "disabled") {
          return {
            kind: "error",
            status: 400,
            code: "bad_request",
            message: "管理员状态仅支持 active 或 disabled",
          };
        }
        if (targetId === currentAdmin.id && v === "disabled") {
          return {
            kind: "error",
            status: 400,
            code: "bad_request",
            message: "不能禁用当前登录的管理员账号",
          };
        }
        if (cur.status === "active" && v === "disabled") {
          const otherActive = (activeAdminIds ?? []).filter((id) => id !== targetId);
          if (otherActive.length === 0) {
            return {
              kind: "error",
              status: 400,
              code: "bad_request",
              message: "至少需要保留一个启用状态的管理员，不能禁用最后一个活跃管理员",
            };
          }
        }
        if (v !== status) {
          status = v;
          changedFields.push("status");
        }
        if (v === "active") {
          failedAttempts = 0;
          lockedUntil = null;
        }
      }

      if (preHashedPassword !== null) {
        passwordHash = preHashedPassword;
        failedAttempts = 0;
        lockedUntil = null;
        changedFields.push("password");
      }

      let updated: AdminRow;
      try {
        const updRes = await tx.query<AdminRow>(
          `UPDATE admins
           SET username = $2, email = $3, role = $4, status = $5,
               password_hash = $6, failed_login_attempts = $7, locked_until = $8, updated_at = NOW()
           WHERE id = $1
           RETURNING ${ADMIN_SELECT_COLS}`,
          [
            targetId,
            username,
            email,
            role,
            status,
            passwordHash,
            failedAttempts,
            lockedUntil instanceof Date ? lockedUntil.toISOString() : lockedUntil,
          ]
        );
        updated = updRes.rows[0]!;
      } catch (err) {
        if (isUniqueViolation(err)) {
          return {
            kind: "error",
            status: 409,
            code: "conflict",
            message: "用户名或邮箱已被其他管理员占用",
          };
        }
        throw err;
      }

      if (status === "disabled" || preHashedPassword !== null) {
        await tx.query(
          `UPDATE admin_sessions SET revoked_at = NOW() WHERE admin_id = $1 AND revoked_at IS NULL`,
          [targetId]
        );
      }

      await writeAuditLog(tx, {
        actorUserId: currentAdmin.id,
        actorType: "admin",
        actorName: currentAdmin.username,
        action: "admin.admin_updated",
        targetType: "admin",
        targetId,
        detail: {
          username: updated.username,
          changedFields,
          status: updated.status,
        },
      });

      return { kind: "ok", admin: adminToView(updated) };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "更新管理员失败");
  }

  if (outcome.kind === "error") {
    return jsonError(c, outcome.status, outcome.code, outcome.message);
  }

  await pgCacheInvalidateNamespaces(db, [CACHE_NS_BOOTSTRAP]);

  return jsonOk(c, { admin: outcome.admin }, 200);
}

// DELETE /api/v1/admin/admins/:id
export async function handleAdminDeleteAdmin(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const targetId = (c.req.param("id") ?? "").trim();
  if (!isValidUUID(targetId)) {
    return jsonError(c, 400, "bad_request", "无效的管理员 ID");
  }
  if (targetId === auth.admin.id) {
    return jsonError(c, 400, "bad_request", "不能删除当前登录的管理员账号");
  }

  const db = services.getDb();
  const currentAdmin = auth.admin;

  type DeleteAdminOutcome =
    | { kind: "error"; status: 400 | 404; code: string; message: string }
    | { kind: "ok" };

  let outcome: DeleteAdminOutcome;
  try {
    outcome = await db.withTransaction<DeleteAdminOutcome>(async (tx) => {
      const activeRes = await tx.query<{ id: string }>(
        `SELECT id FROM admins WHERE status = 'active' ORDER BY id ASC FOR UPDATE`
      );
      const curRes = await tx.query<{
        id: string;
        username: string;
        status: "active" | "disabled";
      }>(`SELECT id, username, status FROM admins WHERE id = $1 FOR UPDATE`, [
        targetId,
      ]);
      const found = curRes.rows[0];
      if (!found) {
        return {
          kind: "error",
          status: 404,
          code: "not_found",
          message: "管理员不存在",
        };
      }

      if (found.status === "active") {
        const otherActive = activeRes.rows.filter((r) => r.id !== targetId);
        if (otherActive.length === 0) {
          return {
            kind: "error",
            status: 400,
            code: "bad_request",
            message: "至少需要保留一个启用状态的管理员，不能删除最后一个活跃管理员",
          };
        }
      }

      await tx.query(
        `UPDATE admin_sessions SET revoked_at = NOW() WHERE admin_id = $1 AND revoked_at IS NULL`,
        [targetId]
      );

      await tx.query(`DELETE FROM admins WHERE id = $1 RETURNING username`, [
        targetId,
      ]);

      await writeAuditLog(tx, {
        actorUserId: currentAdmin.id,
        actorType: "admin",
        actorName: currentAdmin.username,
        action: "admin.admin_deleted",
        targetType: "admin",
        targetId,
        detail: { username: found.username },
      });

      return { kind: "ok" };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "删除管理员失败");
  }

  if (outcome.kind === "error") {
    return jsonError(c, outcome.status, outcome.code, outcome.message);
  }

  await pgCacheInvalidateNamespaces(db, [CACHE_NS_BOOTSTRAP]);

  return jsonOk(c, { ok: true }, 200);
}

// POST /api/v1/admin/accounts
export async function handleAdminCreateAccount(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const parsed = await readJsonObject(c, false);
  if (!parsed.ok) {
    return jsonError(c, 400, "bad_request", parsed.error);
  }
  const req = parsed.data;

  const username = (getStringField(req, "username") ?? "").trim();
  const email = (getStringField(req, "email") ?? "").trim();
  if (!isValidUsername(username)) {
    return jsonError(
      c,
      400,
      "bad_request",
      "用户名须为 2–64 位字母、数字、点、下划线、@ 或连字符"
    );
  }
  if (!isValidEmail(email)) {
    return jsonError(c, 400, "bad_request", "请提供有效的邮箱地址");
  }

  let maxDevices = 3;
  if (req["maxDevices"] !== undefined && req["maxDevices"] !== null) {
    const md = getIntField(req, "maxDevices");
    if (md === undefined || md < 1 || md > 50) {
      return jsonError(c, 400, "bad_request", "设备上限须在 1 至 50 之间");
    }
    maxDevices = md;
  }

  // `users` table stores pure VPN client users only; admin accounts live in `admins`.
  const isAdmin = false;
  const rawRole = (getStringField(req, "role") ?? "").trim();
  const role = rawRole || "成员";

  const expParsed = parseOptionalTime(getStringField(req, "expiresAt") ?? null);
  if (!expParsed.ok) {
    return jsonError(c, 400, "bad_request", expParsed.error);
  }
  const expiresAt = expParsed.value;

  let rawPassword = getStringField(req, "password") ?? "";
  let generatedPassword = "";
  if (rawPassword.trim() === "") {
    generatedPassword = generateRandomPassword(14);
    rawPassword = generatedPassword;
  } else if (rawPassword.length < 6) {
    return jsonError(c, 400, "bad_request", "密码长度至少需要 6 位");
  }

  let pwHash: string;
  try {
    pwHash = await hashPassword(rawPassword);
  } catch {
    return jsonError(c, 500, "internal_error", "密码加密失败");
  }

  const nodeIds = dedupeStrings(getStringArrayField(req, "nodeIds"));
  let defaultNodeId = (getStringField(req, "defaultNodeId") ?? "").trim();
  if (defaultNodeId && !nodeIds.includes(defaultNodeId)) {
    return jsonError(
      c,
      400,
      "bad_request",
      "默认节点必须包含在已分配节点列表中"
    );
  }
  if (!defaultNodeId && nodeIds.length > 0) {
    defaultNodeId = nodeIds[0]!;
  }

  const db = services.getDb();
  const admin = auth.admin;

  type CreateAccOutcome =
    | { kind: "error"; status: 400 | 409 | 500; code: string; message: string }
    | { kind: "ok"; account: AdminAccountView };

  let outcome: CreateAccOutcome;
  try {
    outcome = await db.withTransaction<CreateAccOutcome>(async (tx) => {
      if (nodeIds.length > 0) {
        const missingErr = await verifyNodesExist(tx, nodeIds);
        if (missingErr) {
          return {
            kind: "error",
            status: 400,
            code: "bad_request",
            message: missingErr,
          };
        }
      }

      let created: UserRow;
      try {
        const insRes = await tx.query<UserRow>(
          `INSERT INTO users (username, email, role, is_admin, status, password_hash, max_devices, expires_at)
           VALUES ($1, $2, $3, $4, 'active', $5, $6, $7)
           RETURNING ${USER_SELECT_COLS}`,
          [
            username,
            email,
            role,
            isAdmin,
            pwHash,
            maxDevices,
            expiresAt ? expiresAt.toISOString() : null,
          ]
        );
        created = insRes.rows[0]!;
      } catch (err) {
        if (isUniqueViolation(err)) {
          return {
            kind: "error",
            status: 409,
            code: "conflict",
            message: "用户名或邮箱已存在",
          };
        }
        throw err;
      }

      for (const nid of nodeIds) {
        await tx.query(
          `INSERT INTO user_nodes (user_id, node_id, is_default, granted_by)
           VALUES ($1, $2, $3, $4)`,
          [created.id, nid, nid === defaultNodeId, admin.id]
        );
      }

      await writeAuditLog(tx, {
        actorUserId: admin.id,
        actorType: "admin",
        actorName: admin.username,
        action: "admin.account_created",
        targetType: "user",
        targetId: created.id,
        detail: {
          username: created.username,
          email: created.email,
          maxDevices: Number(created.max_devices),
          nodeIds,
        },
      });

      const account = await buildAdminAccountView(tx, created);
      return { kind: "ok", account };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "创建账号失败");
  }

  if (outcome.kind === "error") {
    return jsonError(c, outcome.status, outcome.code, outcome.message);
  }

  await pgCacheInvalidateNamespaces(db, [CACHE_NS_BOOTSTRAP]);

  return jsonOk(
    c,
    {
      account: outcome.account,
      generatedPassword,
    },
    201
  );
}

// PATCH /api/v1/admin/accounts/:id
export async function handleAdminUpdateAccount(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const accountId = (c.req.param("id") ?? "").trim();
  if (!isValidUUID(accountId)) {
    return jsonError(c, 400, "bad_request", "无效的账号 ID");
  }

  const parsed = await readJsonObject(c, false);
  if (!parsed.ok) {
    return jsonError(c, 400, "bad_request", parsed.error);
  }
  const req = parsed.data;
  const admin = auth.admin;
  const db = services.getDb();

  let preHashedPassword: string | null = null;
  const rawPw = getStringField(req, "password");
  if (rawPw !== undefined && rawPw !== "") {
    if (rawPw.length < 6) {
      return jsonError(c, 400, "bad_request", "新密码长度至少需要 6 位");
    }
    try {
      preHashedPassword = await hashPassword(rawPw);
    } catch {
      return jsonError(c, 500, "internal_error", "密码加密失败");
    }
  }

  type UpdateAccOutcome =
    | {
        kind: "error";
        status: 400 | 404 | 409 | 500;
        code: string;
        message: string;
      }
    | {
        kind: "ok";
        account: AdminAccountView;
        revokedPubKeys: string[];
      };

  let outcome: UpdateAccOutcome;
  try {
    outcome = await db.withTransaction<UpdateAccOutcome>(async (tx) => {
      const curRes = await tx.query<UserRow>(
        `SELECT ${USER_SELECT_COLS} FROM users WHERE id = $1 FOR UPDATE`,
        [accountId]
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

      let username = cur.username;
      let email = cur.email;
      let role = cur.role;
      const isAdmin = false;
      let status: "active" | "disabled" = cur.status;
      let maxDevices = Number(cur.max_devices);
      let expiresAt: Date | string | null = cur.expires_at;
      let passwordHash = cur.password_hash;
      let failedAttempts = Number(cur.failed_login_attempts);
      let lockedUntil: Date | string | null = cur.locked_until;
      let bumpSync = false;
      const changedFields: string[] = [];

      const reqUsername = getStringField(req, "username");
      if (reqUsername !== undefined) {
        const v = reqUsername.trim();
        if (!isValidUsername(v)) {
          return {
            kind: "error",
            status: 400,
            code: "bad_request",
            message: "用户名须为 2–64 位字母、数字、点、下划线、@ 或连字符",
          };
        }
        if (v !== username) {
          username = v;
          changedFields.push("username");
        }
      }

      const reqEmail = getStringField(req, "email");
      if (reqEmail !== undefined) {
        const v = reqEmail.trim();
        if (!isValidEmail(v)) {
          return {
            kind: "error",
            status: 400,
            code: "bad_request",
            message: "请提供有效的邮箱地址",
          };
        }
        if (v !== email) {
          email = v;
          changedFields.push("email");
        }
      }

      const reqRole = getStringField(req, "role");
      if (reqRole !== undefined) {
        const v = reqRole.trim();
        if (v && v !== role) {
          role = v;
          changedFields.push("role");
        }
      }

      const reqStatus = getStringField(req, "status");
      if (reqStatus !== undefined) {
        const v = reqStatus.trim();
        if (v !== "active" && v !== "disabled") {
          return {
            kind: "error",
            status: 400,
            code: "bad_request",
            message: "账号状态仅支持 active 或 disabled",
          };
        }
        if (v !== status) {
          status = v;
          bumpSync = true;
          changedFields.push("status");
        }
        if (v === "active") {
          failedAttempts = 0;
          lockedUntil = null;
        }
      }

      if (req["maxDevices"] !== undefined && req["maxDevices"] !== null) {
        const md = getIntField(req, "maxDevices");
        if (md === undefined || md < 1 || md > 50) {
          return {
            kind: "error",
            status: 400,
            code: "bad_request",
            message: "设备上限须在 1 至 50 之间",
          };
        }
        if (md !== maxDevices) {
          maxDevices = md;
          bumpSync = true;
          changedFields.push("maxDevices");
        }
      }

      const clearExpiry = getBooleanField(req, "clearExpiry") ?? false;
      if (clearExpiry) {
        if (expiresAt !== null) {
          expiresAt = null;
          bumpSync = true;
          changedFields.push("expiresAt");
        }
      } else if (req["expiresAt"] !== undefined && req["expiresAt"] !== null) {
        const expRes = parseOptionalTime(getStringField(req, "expiresAt"));
        if (!expRes.ok) {
          return {
            kind: "error",
            status: 400,
            code: "bad_request",
            message: expRes.error,
          };
        }
        expiresAt = expRes.value ? expRes.value.toISOString() : null;
        bumpSync = true;
        changedFields.push("expiresAt");
      }

      if (preHashedPassword !== null) {
        passwordHash = preHashedPassword;
        failedAttempts = 0;
        lockedUntil = null;
        bumpSync = true;
        changedFields.push("password");
      }

      const reqNodeIds = getStringArrayField(req, "nodeIds");
      const hasDefaultNodeField =
        Object.prototype.hasOwnProperty.call(req, "defaultNodeId") &&
        req["defaultNodeId"] !== null &&
        req["defaultNodeId"] !== undefined;
      const reqDefaultNodeId = hasDefaultNodeField
        ? (getStringField(req, "defaultNodeId") ?? "").trim()
        : undefined;

      if (reqNodeIds !== undefined) {
        const newNodeIds = dedupeStrings(reqNodeIds);
        if (newNodeIds.length > 0) {
          const missingErr = await verifyNodesExist(tx, newNodeIds);
          if (missingErr) {
            return {
              kind: "error",
              status: 400,
              code: "bad_request",
              message: missingErr,
            };
          }
        }

        const { defaultNodeId: prevDefault } = await listUserNodeBindings(
          tx,
          accountId
        );
        let targetDefault = "";
        if (reqDefaultNodeId !== undefined) {
          targetDefault = reqDefaultNodeId;
          if (targetDefault && !newNodeIds.includes(targetDefault)) {
            return {
              kind: "error",
              status: 400,
              code: "bad_request",
              message: "默认节点必须包含在已分配节点列表中",
            };
          }
        } else if (prevDefault && newNodeIds.includes(prevDefault)) {
          targetDefault = prevDefault;
        } else if (newNodeIds.length > 0) {
          targetDefault = newNodeIds[0]!;
        }

        await tx.query(`DELETE FROM user_nodes WHERE user_id = $1`, [accountId]);
        for (const nid of newNodeIds) {
          await tx.query(
            `INSERT INTO user_nodes (user_id, node_id, is_default, granted_by)
             VALUES ($1, $2, $3, $4)`,
            [accountId, nid, nid === targetDefault, admin.id]
          );
        }
        bumpSync = true;
        changedFields.push("nodeIds");
      } else if (reqDefaultNodeId !== undefined) {
        const { nodeIds: curNodeIds } = await listUserNodeBindings(tx, accountId);
        if (reqDefaultNodeId && !curNodeIds.includes(reqDefaultNodeId)) {
          return {
            kind: "error",
            status: 400,
            code: "bad_request",
            message: "该节点尚未分配给此账号",
          };
        }
        await tx.query(
          `UPDATE user_nodes SET is_default = FALSE WHERE user_id = $1`,
          [accountId]
        );
        if (reqDefaultNodeId) {
          await tx.query(
            `UPDATE user_nodes SET is_default = TRUE WHERE user_id = $1 AND node_id = $2`,
            [accountId, reqDefaultNodeId]
          );
        }
        bumpSync = true;
        changedFields.push("defaultNodeId");
      }

      const syncVersion = Number(cur.sync_version) + (bumpSync ? 1 : 0);

      let updated: UserRow;
      try {
        const updRes = await tx.query<UserRow>(
          `UPDATE users
           SET username = $2, email = $3, role = $4, is_admin = $5, status = $6,
               password_hash = $7, max_devices = $8, expires_at = $9, sync_version = $10,
               failed_login_attempts = $11, locked_until = $12, updated_at = NOW()
           WHERE id = $1
           RETURNING ${USER_SELECT_COLS}`,
          [
            accountId,
            username,
            email,
            role,
            isAdmin,
            status,
            passwordHash,
            maxDevices,
            expiresAt instanceof Date ? expiresAt.toISOString() : expiresAt,
            syncVersion,
            failedAttempts,
            lockedUntil instanceof Date ? lockedUntil.toISOString() : lockedUntil,
          ]
        );
        updated = updRes.rows[0]!;
      } catch (err) {
        if (isUniqueViolation(err)) {
          return {
            kind: "error",
            status: 409,
            code: "conflict",
            message: "用户名或邮箱已被其他账号占用",
          };
        }
        throw err;
      }

      const revokedPubKeys: string[] = [];
      if (status === "disabled") {
        const revRes = await tx.query<{ wg_public_key: string }>(
          `UPDATE devices
           SET revoked_at = NOW(), refresh_token_hash = ''
           WHERE user_id = $1 AND revoked_at IS NULL
           RETURNING wg_public_key`,
          [accountId]
        );
        for (const r of revRes.rows) {
          if (r.wg_public_key) {
            revokedPubKeys.push(r.wg_public_key);
          }
        }
      }

      await writeAuditLog(tx, {
        actorUserId: admin.id,
        actorType: "admin",
        actorName: admin.username,
        action: "admin.account_updated",
        targetType: "user",
        targetId: accountId,
        detail: {
          username: updated.username,
          changedFields,
          status: updated.status,
        },
      });

      const account = await buildAdminAccountView(tx, updated);
      return { kind: "ok", account, revokedPubKeys };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "更新账号失败");
  }

  if (outcome.kind === "error") {
    return jsonError(c, outcome.status, outcome.code, outcome.message);
  }

  await pgCacheInvalidateNamespaces(db, [
    CACHE_NS_BOOTSTRAP,
    CACHE_NS_CLIENT_SYNC,
  ]);

  const agent = services.getAgent();
  if (agent.enabled && outcome.revokedPubKeys.length > 0) {
    for (const pk of outcome.revokedPubKeys) {
      scheduleBackground(c, agent.deletePeer(pk));
    }
  }

  return jsonOk(c, { account: outcome.account }, 200);
}

// DELETE /api/v1/admin/accounts/:id
export async function handleAdminDeleteAccount(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const accountId = (c.req.param("id") ?? "").trim();
  if (!isValidUUID(accountId)) {
    return jsonError(c, 400, "bad_request", "无效的账号 ID");
  }

  const db = services.getDb();
  const admin = auth.admin;

  type DeleteOutcome =
    | { kind: "not_found" }
    | { kind: "ok"; revokedPubKeys: string[] };

  let outcome: DeleteOutcome;
  try {
    outcome = await db.withTransaction<DeleteOutcome>(async (tx) => {
      const devKeysRes = await tx.query<{ wg_public_key: string }>(
        `SELECT wg_public_key FROM devices WHERE user_id = $1 AND revoked_at IS NULL AND wg_public_key <> ''`,
        [accountId]
      );
      const delRes = await tx.query<{ username: string }>(
        `DELETE FROM users WHERE id = $1 RETURNING username`,
        [accountId]
      );
      const deleted = delRes.rows[0];
      if (!deleted) {
        return { kind: "not_found" };
      }

      await writeAuditLog(tx, {
        actorUserId: admin.id,
        actorType: "admin",
        actorName: admin.username,
        action: "admin.account_deleted",
        targetType: "user",
        targetId: accountId,
        detail: { username: deleted.username },
      });

      return {
        kind: "ok",
        revokedPubKeys: devKeysRes.rows
          .map((r) => r.wg_public_key)
          .filter(Boolean),
      };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "删除账号失败");
  }

  if (outcome.kind === "not_found") {
    return jsonError(c, 404, "not_found", "账号不存在");
  }

  await pgCacheInvalidateNamespaces(db, [
    CACHE_NS_BOOTSTRAP,
    CACHE_NS_CLIENT_SYNC,
  ]);

  const agent = services.getAgent();
  if (agent.enabled && outcome.revokedPubKeys.length > 0) {
    for (const pk of outcome.revokedPubKeys) {
      scheduleBackground(c, agent.deletePeer(pk));
    }
  }

  return jsonOk(c, { ok: true }, 200);
}

// PUT /api/v1/admin/accounts/:id/nodes/:nodeId
export async function handleAdminGrantAccountNode(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const accountId = (c.req.param("id") ?? "").trim();
  const nodeId = (c.req.param("nodeId") ?? "").trim();
  if (!isValidUUID(accountId)) {
    return jsonError(c, 400, "bad_request", "无效的账号 ID");
  }
  const nodeIdErr = validateNodeId(nodeId);
  if (nodeIdErr) {
    return jsonError(c, 400, "bad_request", nodeIdErr);
  }

  const parsed = await readJsonObject(c, true);
  if (!parsed.ok) {
    return jsonError(c, 400, "bad_request", parsed.error);
  }
  const isDefault = getBooleanField(parsed.data, "isDefault");

  const db = services.getDb();
  const admin = auth.admin;

  type GrantOutcome =
    | { kind: "error"; status: 404; code: string; message: string }
    | {
        kind: "ok";
        userId: string;
        nodeIds: string[];
        defaultNodeId: string | null;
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
      const nodeCheck = await tx.query<{ id: string }>(
        `SELECT id FROM nodes WHERE id = $1`,
        [nodeId]
      );
      if (nodeCheck.rows.length === 0) {
        return {
          kind: "error",
          status: 404,
          code: "not_found",
          message: "节点不存在",
        };
      }

      if (isDefault === true) {
        await tx.query(
          `UPDATE user_nodes SET is_default = FALSE WHERE user_id = $1`,
          [accountId]
        );
      }

      if (isDefault !== undefined) {
        await tx.query(
          `INSERT INTO user_nodes (user_id, node_id, is_default, granted_by)
           VALUES ($1, $2, $3, $4)
           ON CONFLICT (user_id, node_id)
           DO UPDATE SET is_default = EXCLUDED.is_default, granted_at = NOW(), granted_by = EXCLUDED.granted_by`,
          [accountId, nodeId, isDefault, admin.id]
        );
      } else {
        await tx.query(
          `INSERT INTO user_nodes (user_id, node_id, is_default, granted_by)
           VALUES ($1, $2, FALSE, $3)
           ON CONFLICT (user_id, node_id)
           DO UPDATE SET granted_at = NOW(), granted_by = EXCLUDED.granted_by`,
          [accountId, nodeId, admin.id]
        );
      }

      const verRes = await tx.query<{ sync_version: number | string }>(
        `UPDATE users SET sync_version = sync_version + 1, updated_at = NOW()
         WHERE id = $1 RETURNING sync_version`,
        [accountId]
      );
      const syncVersion = Number(verRes.rows[0]?.sync_version ?? 1);
      const { nodeIds, defaultNodeId } = await listUserNodeBindings(
        tx,
        accountId
      );

      const detail: Record<string, unknown> = { nodeId };
      if (isDefault !== undefined) {
        detail["isDefault"] = isDefault;
      }
      await writeAuditLog(tx, {
        actorUserId: admin.id,
        actorType: "admin",
        actorName: admin.username,
        action: "admin.account_node_granted",
        targetType: "user",
        targetId: accountId,
        detail,
      });

      return {
        kind: "ok",
        userId: accountId,
        nodeIds,
        defaultNodeId,
        syncVersion,
      };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "授予节点权限失败");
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
      nodeIds: outcome.nodeIds,
      defaultNodeId: outcome.defaultNodeId,
      syncVersion: outcome.syncVersion,
    },
    200
  );
}

// DELETE /api/v1/admin/accounts/:id/nodes/:nodeId
export async function handleAdminRevokeAccountNode(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const accountId = (c.req.param("id") ?? "").trim();
  const nodeId = (c.req.param("nodeId") ?? "").trim();
  if (!isValidUUID(accountId)) {
    return jsonError(c, 400, "bad_request", "无效的账号 ID");
  }
  const nodeIdErr = validateNodeId(nodeId);
  if (nodeIdErr) {
    return jsonError(c, 400, "bad_request", nodeIdErr);
  }

  const db = services.getDb();
  const admin = auth.admin;

  type RevokeOutcome =
    | { kind: "not_found" }
    | {
        kind: "ok";
        userId: string;
        nodeIds: string[];
        defaultNodeId: string | null;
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

      await tx.query(
        `DELETE FROM user_nodes WHERE user_id = $1 AND node_id = $2`,
        [accountId, nodeId]
      );

      const verRes = await tx.query<{ sync_version: number | string }>(
        `UPDATE users SET sync_version = sync_version + 1, updated_at = NOW()
         WHERE id = $1 RETURNING sync_version`,
        [accountId]
      );
      const syncVersion = Number(verRes.rows[0]?.sync_version ?? 1);
      const { nodeIds, defaultNodeId } = await listUserNodeBindings(
        tx,
        accountId
      );

      await writeAuditLog(tx, {
        actorUserId: admin.id,
        actorType: "admin",
        actorName: admin.username,
        action: "admin.account_node_revoked",
        targetType: "user",
        targetId: accountId,
        detail: { nodeId },
      });

      return {
        kind: "ok",
        userId: accountId,
        nodeIds,
        defaultNodeId,
        syncVersion,
      };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "撤销节点权限失败");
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
      nodeIds: outcome.nodeIds,
      defaultNodeId: outcome.defaultNodeId,
      syncVersion: outcome.syncVersion,
    },
    200
  );
}

// DELETE /api/v1/admin/accounts/:id/devices/:deviceId
export async function handleAdminRevokeAccountDevice(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const accountId = (c.req.param("id") ?? "").trim();
  const deviceId = (c.req.param("deviceId") ?? "").trim();
  if (!isValidUUID(accountId) || !isValidUUID(deviceId)) {
    return jsonError(c, 400, "bad_request", "无效的账号或设备 ID");
  }

  const db = services.getDb();
  const admin = auth.admin;

  try {
    const res = await db.query<{ wg_public_key: string }>(
      `UPDATE devices
       SET revoked_at = NOW(), refresh_token_hash = ''
       WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL
       RETURNING wg_public_key`,
      [deviceId, accountId]
    );
    if (res.rowCount === 0) {
      return jsonError(c, 404, "not_found", "未找到该账号下的活跃设备");
    }

    await writeAuditLog(db, {
      actorUserId: admin.id,
      actorType: "admin",
      actorName: admin.username,
      action: "admin.device_revoked",
      targetType: "device",
      targetId: deviceId,
      detail: { userId: accountId },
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

// GET /api/v1/admin/nodes
export async function handleAdminListNodes(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const db = services.getDb();
  try {
    const res = await db.query<NodeRow & { assigned_count: number | string }>(
      `SELECT n.id, n.name, n.region_code, n.server_label, n.exit_ip, n.status, n.latency_ms,
              n.protocols, n.wireguard_config, n.extra_proxies_yaml, n.protocol_type,
              n.endpoint_host, n.endpoint_port, n.relay_json, n.sort_order, n.created_at, n.updated_at,
              COALESCE(cnt.assigned_count, 0) AS assigned_count
       FROM nodes n
       LEFT JOIN (
         SELECT node_id, COUNT(*)::INT AS assigned_count FROM user_nodes GROUP BY node_id
       ) cnt ON cnt.node_id = n.id
       ORDER BY n.sort_order ASC, n.name ASC`
    );
    const nodes = res.rows.map((row) =>
      nodeToAdminView(row, Number(row.assigned_count ?? 0))
    );
    return jsonOk(c, { nodes }, 200);
  } catch {
    return jsonError(c, 500, "internal_error", "查询节点列表失败");
  }
}

// GET /api/v1/admin/nodes/:id
export async function handleAdminGetNode(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const nodeId = (c.req.param("id") ?? "").trim();
  const nodeIdErr = validateNodeId(nodeId);
  if (nodeIdErr) {
    return jsonError(c, 400, "bad_request", nodeIdErr);
  }

  const db = services.getDb();
  try {
    const res = await db.query<NodeRow & { assigned_count: number | string }>(
      `SELECT n.id, n.name, n.region_code, n.server_label, n.exit_ip, n.status, n.latency_ms,
              n.protocols, n.wireguard_config, n.extra_proxies_yaml, n.protocol_type,
              n.endpoint_host, n.endpoint_port, n.relay_json, n.sort_order, n.created_at, n.updated_at,
              (SELECT COUNT(*)::INT FROM user_nodes un WHERE un.node_id = n.id) AS assigned_count
       FROM nodes n
       WHERE n.id = $1`,
      [nodeId]
    );
    const row = res.rows[0];
    if (!row) {
      return jsonError(c, 404, "not_found", "节点不存在");
    }
    const includeConfig =
      c.req.query("includeConfig") === "1" ||
      c.req.query("includeConfig") === "true";
    const baseView = nodeToAdminView(row, Number(row.assigned_count ?? 0));
    const nodePayload = includeConfig
      ? {
          ...baseView,
          wireGuardConfig: row.wireguard_config ?? "",
          extraProxiesYAML: row.extra_proxies_yaml ?? "",
        }
      : baseView;
    return jsonOk(c, { node: nodePayload }, 200);
  } catch {
    return jsonError(c, 500, "internal_error", "读取节点详情失败");
  }
}

function sanitizeShellLiteral(raw: string, fallback: string): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9._:/\-[\]]+/g, "").slice(0, 96);
  return cleaned || fallback;
}

function buildServerDeployScript(params: {
  nodeId: string;
  nodeName: string;
  port: number;
  subnetPrefix: string;
  endpointHost: string;
}): string {
  const safeId = sanitizeShellLiteral(params.nodeId, "yg-node");
  const safePort = Number.isInteger(params.port) && params.port >= 1 && params.port <= 65535 ? params.port : 51820;
  const safePrefix = /^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(params.subnetPrefix)
    ? params.subnetPrefix
    : "10.66.68";
  const safeHost = sanitizeShellLiteral(params.endpointHost, "");
  const safeLabel = params.nodeName.replace(/[\r\n`$"\\]/g, "").slice(0, 48) || safeId;

  return `#!/usr/bin/env bash
# YG VPN Server Bootstrap · ${safeLabel} (${safeId})
# Target: Ubuntu 24.04 LTS (root)
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 权限执行（sudo bash ...）" >&2
  exit 1
fi

NODE_ID='${safeId}'
WG_IFACE='wg0'
WG_PORT='${safePort}'
WG_PREFIX='${safePrefix}'
PREFERRED_HOST='${safeHost}'

if [ -f "/etc/wireguard/\${WG_IFACE}.conf" ]; then
  echo "检测到 /etc/wireguard/\${WG_IFACE}.conf 已存在，为避免覆盖现有配置已中止。" >&2
  echo "如需重装请先备份：mv /etc/wireguard/\${WG_IFACE}.conf /etc/wireguard/\${WG_IFACE}.conf.bak" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq wireguard wireguard-tools iptables iproute2 curl

cat >/etc/sysctl.d/99-yg-vpn.conf <<'SYSCTL'
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=1
SYSCTL
sysctl --system >/dev/null

DEFAULT_IF="$(ip -4 route show default | awk 'NR==1{print $5}')"
if [ -z "\${DEFAULT_IF}" ]; then
  echo "无法自动识别默认出口网卡" >&2
  exit 1
fi

PUBLIC_IPV4="$(curl -4 -fsS --max-time 8 https://api.ipify.org 2>/dev/null || ip -4 -o addr show dev "\${DEFAULT_IF}" scope global | awk '{print $4}' | cut -d/ -f1 | head -n1)"
PUBLIC_IPV6="$(curl -6 -fsS --max-time 8 https://api6.ipify.org 2>/dev/null || ip -6 -o addr show dev "\${DEFAULT_IF}" scope global | awk '{print $4}' | cut -d/ -f1 | head -n1 || true)"

umask 077
mkdir -p /etc/wireguard
SERVER_PRIV="$(wg genkey)"
SERVER_PUB="$(printf '%s' "\${SERVER_PRIV}" | wg pubkey)"
CLIENT_PRIV="$(wg genkey)"
CLIENT_PUB="$(printf '%s' "\${CLIENT_PRIV}" | wg pubkey)"

cat >"/etc/wireguard/\${WG_IFACE}.conf" <<WGCONF
[Interface]
Address = \${WG_PREFIX}.1/24
ListenPort = \${WG_PORT}
PrivateKey = \${SERVER_PRIV}
SaveConfig = false
PostUp = iptables -t nat -A POSTROUTING -s \${WG_PREFIX}.0/24 -o \${DEFAULT_IF} -j MASQUERADE; iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -s \${WG_PREFIX}.0/24 -o \${DEFAULT_IF} -j MASQUERADE; iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT

[Peer]
PublicKey = \${CLIENT_PUB}
AllowedIPs = \${WG_PREFIX}.2/32
WGCONF

chmod 600 "/etc/wireguard/\${WG_IFACE}.conf"
systemctl enable --now "wg-quick@\${WG_IFACE}"

if [ -n "\${PREFERRED_HOST}" ]; then
  case "\${PREFERRED_HOST}" in
    *:*) ENDPOINT="[\${PREFERRED_HOST}]:\${WG_PORT}" ;;
    *)   ENDPOINT="\${PREFERRED_HOST}:\${WG_PORT}" ;;
  esac
elif [ -n "\${PUBLIC_IPV6}" ]; then
  ENDPOINT="[\${PUBLIC_IPV6}]:\${WG_PORT}"
else
  ENDPOINT="\${PUBLIC_IPV4}:\${WG_PORT}"
fi

CLIENT_CONF="/root/yg-vpn-\${NODE_ID}-client.conf"
cat >"\${CLIENT_CONF}" <<CLICONF
[Interface]
PrivateKey = \${CLIENT_PRIV}
Address = \${WG_PREFIX}.2/32
DNS = 1.1.1.1, 8.8.8.8
MTU = 1280

[Peer]
PublicKey = \${SERVER_PUB}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = \${ENDPOINT}
PersistentKeepalive = 25
CLICONF
chmod 600 "\${CLIENT_CONF}"

echo "============================================================"
echo "YG VPN 节点部署完成"
echo "出口 IPv4 : \${PUBLIC_IPV4:-未检测到}"
echo "出口 IPv6 : \${PUBLIC_IPV6:-未检测到}"
echo "服务端公钥: \${SERVER_PUB}"
echo "客户端配置已保存至: \${CLIENT_CONF}"
echo "----------- 复制以下内容到 YG VPN 后台「WireGuard 配置」 -----------"
cat "\${CLIENT_CONF}"
echo "------------------------------------------------------------"
`;
}

// GET /api/v1/admin/nodes/:id/deploy-script
export async function handleAdminGetNodeDeployScript(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const nodeId = (c.req.param("id") ?? "").trim();
  const nodeIdErr = validateNodeId(nodeId);
  if (nodeIdErr) {
    return jsonError(c, 400, "bad_request", nodeIdErr);
  }

  const db = services.getDb();
  try {
    const res = await db.query<NodeRow>(
      `SELECT ${NODE_SELECT_COLS} FROM nodes WHERE id = $1`,
      [nodeId]
    );
    const row = res.rows[0];
    if (!row) {
      return jsonError(c, 404, "not_found", "节点不存在");
    }

    const rawPort = Number(c.req.query("port") ?? row.endpoint_port ?? 51820);
    const port =
      Number.isInteger(rawPort) && rawPort >= 1 && rawPort <= 65535
        ? rawPort
        : 51820;

    const existingAddr = extractWGAddressIPv4(row.wireguard_config ?? "");
    const derivedPrefix = existingAddr ? existingAddr.join(".") : "10.66.68";
    const queryPrefix = (c.req.query("subnetPrefix") ?? "").trim();
    const subnetPrefix = /^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(queryPrefix)
      ? queryPrefix
      : derivedPrefix;

    const endpointHost = (
      c.req.query("endpointHost") ??
      row.endpoint_host ??
      row.exit_ip ??
      ""
    ).trim();

    const script = buildServerDeployScript({
      nodeId: row.id,
      nodeName: row.name,
      port,
      subnetPrefix,
      endpointHost,
    });
    const filename = `yg-vpn-deploy-${sanitizeShellLiteral(row.id, "node")}.sh`;

    if (c.req.query("format") === "sh") {
      return new Response(script, {
        status: 200,
        headers: {
          "Content-Type": "text/x-shellscript; charset=utf-8",
          "Content-Disposition": `attachment; filename="${filename}"`,
          "Cache-Control": "no-store",
        },
      });
    }

    return jsonOk(
      c,
      {
        nodeId: row.id,
        filename,
        port,
        subnetPrefix,
        endpointHost,
        script,
      },
      200
    );
  } catch {
    return jsonError(c, 500, "internal_error", "生成部署脚本失败");
  }
}

// POST /api/v1/admin/nodes
export async function handleAdminCreateNode(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const parsed = await readJsonObject(c, false);
  if (!parsed.ok) {
    return jsonError(c, 400, "bad_request", parsed.error);
  }
  const req = parsed.data;

  const name = (getStringField(req, "name") ?? "").trim();
  if (!name) {
    return jsonError(c, 400, "bad_request", "请填写节点名称");
  }

  let wgConfig = stripBom(getStringField(req, "wireGuardConfig") ?? "");
  const hasWG = wgConfig.trim() !== "";

  let extraYAML: string | null = null;
  let hasExtra = false;
  const rawExtra = getStringField(req, "extraProxiesYAML");
  if (rawExtra !== undefined) {
    const trimmed = stripBom(rawExtra).trim();
    if (trimmed !== "") {
      const check = validateExtraProxiesYAML(rawExtra);
      if (!check.ok) {
        return jsonError(c, 400, "bad_request", check.error);
      }
      extraYAML = stripBom(rawExtra);
      hasExtra = true;
    }
  }

  if (!hasWG && !hasExtra) {
    return jsonError(
      c,
      400,
      "bad_request",
      "WireGuard 配置与附加代理 YAML 至少需提供其一"
    );
  }
  if (hasWG) {
    const wgErr = validateWireGuardConfig(wgConfig);
    if (wgErr) {
      return jsonError(c, 400, "bad_request", wgErr);
    }
  } else {
    wgConfig = "";
  }

  const relayInput = parseRelayInput(req["relay"]);
  if (relayInput === "invalid") {
    return jsonError(c, 400, "bad_request", "SSH 中继配置格式无效");
  }
  if (relayInput) {
    const relayErr = validateRelayConfig(relayInput);
    if (relayErr) {
      return jsonError(c, 400, "bad_request", relayErr);
    }
  }

  const rawStatus = (getStringField(req, "status") ?? "").trim();
  const status = rawStatus === "" ? "online" : rawStatus;
  if (status !== "online" && status !== "maintenance" && status !== "offline") {
    return jsonError(
      c,
      400,
      "bad_request",
      "节点状态仅支持 online、maintenance 或 offline"
    );
  }

  let endpointPort: number | null = null;
  if (req["endpointPort"] !== undefined && req["endpointPort"] !== null) {
    const epPort = getIntField(req, "endpointPort");
    if (epPort === undefined || (epPort !== 0 && (epPort < 1 || epPort > 65535))) {
      return jsonError(c, 400, "bad_request", "节点端口有效范围为 1–65535");
    }
    if (epPort !== 0) {
      endpointPort = epPort;
    }
  }

  let endpointHost = trimOptionalString(getStringField(req, "endpointHost"));
  const protocolType = trimOptionalString(getStringField(req, "protocolType"));
  let exitIP = (getStringField(req, "exitIP") ?? "").trim();

  if (hasWG) {
    const ep = extractWGEndpoint(wgConfig);
    if (!endpointHost && ep.host) {
      endpointHost = ep.host;
    }
    if (endpointPort === null && ep.port > 0) {
      endpointPort = ep.port;
    }
  }
  if (hasExtra && extraYAML) {
    const meta = extractExtraProxyMeta(extraYAML);
    if (!endpointHost && meta.host) {
      endpointHost = meta.host;
    }
    if (endpointPort === null && meta.port > 0) {
      endpointPort = meta.port;
    }
    if (!exitIP && meta.exitIP) {
      exitIP = meta.exitIP;
    }
  }

  let protocols = cleanProtocols(getStringArrayField(req, "protocols") ?? []);
  if (protocols.length === 0) {
    protocols = inferProtocols(wgConfig, extraYAML, protocolType);
  }

  const regionCode = normalizeRegionCode(getStringField(req, "regionCode") ?? "");
  const serverLabel = (getStringField(req, "serverLabel") ?? "").trim() || name;
  const latencyMs =
    req["latencyMs"] === undefined || req["latencyMs"] === null
      ? null
      : (getIntField(req, "latencyMs") ?? null);
  const sortOrder = getIntField(req, "sortOrder") ?? 0;

  let nodeId = (getStringField(req, "id") ?? "").trim();
  let autoSlug = false;
  if (nodeId) {
    const err = validateNodeId(nodeId);
    if (err) {
      return jsonError(c, 400, "bad_request", err);
    }
  } else {
    nodeId = slugifyNodeId(name);
    autoSlug = true;
  }

  const db = services.getDb();
  const admin = auth.admin;

  if (autoSlug) {
    const existsRes = await db
      .query<{ id: string }>(`SELECT id FROM nodes WHERE id = $1`, [nodeId])
      .catch(() => ({ rows: [] as { id: string }[], rowCount: 0 }));
    if (existsRes.rows.length > 0) {
      nodeId = `${nodeId}-${randomHex(3)}`;
    }
  }

  const relayJsonStr = relayInput ? JSON.stringify(relayInput) : null;

  type CreateNodeOutcome =
    | { kind: "conflict"; message: string }
    | { kind: "ok"; node: NodeRow };

  let outcome: CreateNodeOutcome;
  try {
    outcome = await db.withTransaction<CreateNodeOutcome>(async (tx) => {
      let created: NodeRow;
      try {
        const insRes = await tx.query<NodeRow>(
          `INSERT INTO nodes (
             id, name, region_code, server_label, exit_ip, status, latency_ms,
             protocols, wireguard_config, extra_proxies_yaml, protocol_type,
             endpoint_host, endpoint_port, relay_json, sort_order
           )
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::jsonb,$15)
           RETURNING ${NODE_SELECT_COLS}`,
          [
            nodeId,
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
          ]
        );
        created = insRes.rows[0]!;
      } catch (err) {
        if (isUniqueViolation(err)) {
          return { kind: "conflict", message: `节点 ID "${nodeId}" 已存在` };
        }
        throw err;
      }

      await writeAuditLog(tx, {
        actorUserId: admin.id,
        actorType: "admin",
        actorName: admin.username,
        action: "admin.node_created",
        targetType: "node",
        targetId: created.id,
        detail: {
          name: created.name,
          regionCode: created.region_code,
          status: created.status,
          protocols: created.protocols ?? [],
        },
      });

      return { kind: "ok", node: created };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "保存节点失败");
  }

  if (outcome.kind === "conflict") {
    return jsonError(c, 409, "conflict", outcome.message);
  }

  const createdNodeView = nodeToAdminView(outcome.node, 0);
  const probePayload: NodeProbeCachePayload = {
    nodeId: createdNodeView.id,
    status: createdNodeView.status,
    latencyMs: createdNodeView.latencyMs,
    exitIP: createdNodeView.exitIP,
    updatedAt: createdNodeView.updatedAt,
  };
  await Promise.all([
    pgCacheSet(
      db,
      nodeProbeCacheKey(createdNodeView.id),
      CACHE_NS_NODE_PROBE,
      probePayload,
      CACHE_TTL_NODE_PROBE_SEC
    ),
    pgCacheInvalidateNamespaces(db, [
      CACHE_NS_BOOTSTRAP,
      CACHE_NS_CLIENT_SYNC,
    ]),
  ]);

  return jsonOk(c, { node: createdNodeView }, 201);
}

// PATCH /api/v1/admin/nodes/:id
export async function handleAdminUpdateNode(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const nodeId = (c.req.param("id") ?? "").trim();
  const nodeIdErr = validateNodeId(nodeId);
  if (nodeIdErr) {
    return jsonError(c, 400, "bad_request", nodeIdErr);
  }

  const parsed = await readJsonObject(c, false);
  if (!parsed.ok) {
    return jsonError(c, 400, "bad_request", parsed.error);
  }
  const req = parsed.data;
  const db = services.getDb();
  const admin = auth.admin;

  type UpdateNodeOutcome =
    | { kind: "error"; status: 400 | 404; code: string; message: string }
    | { kind: "ok"; node: AdminNodeView; affectedUsers: number };

  let outcome: UpdateNodeOutcome;
  try {
    outcome = await db.withTransaction<UpdateNodeOutcome>(async (tx) => {
      const curRes = await tx.query<NodeRow>(
        `SELECT ${NODE_SELECT_COLS} FROM nodes WHERE id = $1 FOR UPDATE`,
        [nodeId]
      );
      const cur = curRes.rows[0];
      if (!cur) {
        return {
          kind: "error",
          status: 404,
          code: "not_found",
          message: "节点不存在",
        };
      }

      let name = cur.name;
      let regionCode = cur.region_code;
      let serverLabel = cur.server_label;
      let exitIP = cur.exit_ip;
      let status: "online" | "maintenance" | "offline" = cur.status;
      let latencyMs: number | null = cur.latency_ms;
      let protocols: string[] = Array.isArray(cur.protocols)
        ? [...cur.protocols]
        : [];
      let wgConfig = cur.wireguard_config;
      let extraYAML: string | null = cur.extra_proxies_yaml;
      let protocolType: string | null = cur.protocol_type;
      let endpointHost: string | null = cur.endpoint_host;
      let endpointPort: number | null = cur.endpoint_port;
      let relayObj: RelayConfig | null = parseRelayJson(cur.relay_json);
      let sortOrder = Number(cur.sort_order);
      let syncChanged = false;
      let protocolSourceChanged = false;
      const changedFields: string[] = [];

      const reqName = getStringField(req, "name");
      if (reqName !== undefined) {
        const v = reqName.trim();
        if (!v) {
          return {
            kind: "error",
            status: 400,
            code: "bad_request",
            message: "节点名称不能为空",
          };
        }
        if (v !== name) {
          name = v;
          syncChanged = true;
          changedFields.push("name");
        }
      }

      const reqRegion = getStringField(req, "regionCode");
      if (reqRegion !== undefined) {
        const v = normalizeRegionCode(reqRegion);
        if (v !== regionCode) {
          regionCode = v;
          syncChanged = true;
          changedFields.push("regionCode");
        }
      }

      const reqLabel = getStringField(req, "serverLabel");
      if (reqLabel !== undefined) {
        const v = reqLabel.trim();
        if (v !== serverLabel) {
          serverLabel = v;
          syncChanged = true;
          changedFields.push("serverLabel");
        }
      }

      const reqExitIP = getStringField(req, "exitIP");
      if (reqExitIP !== undefined) {
        const v = reqExitIP.trim();
        if (v !== exitIP) {
          exitIP = v;
          syncChanged = true;
          changedFields.push("exitIP");
        }
      }

      const reqStatus = getStringField(req, "status");
      if (reqStatus !== undefined) {
        const v = reqStatus.trim();
        if (v !== "online" && v !== "maintenance" && v !== "offline") {
          return {
            kind: "error",
            status: 400,
            code: "bad_request",
            message: "节点状态仅支持 online、maintenance 或 offline",
          };
        }
        if (v !== status) {
          status = v;
          syncChanged = true;
          changedFields.push("status");
        }
      }

      if (Object.prototype.hasOwnProperty.call(req, "latencyMs")) {
        if (req["latencyMs"] === null) {
          if (latencyMs !== null) {
            latencyMs = null;
            syncChanged = true;
            changedFields.push("latencyMs");
          }
        } else {
          const lat = getIntField(req, "latencyMs");
          if (lat !== undefined && lat !== latencyMs) {
            latencyMs = lat;
            syncChanged = true;
            changedFields.push("latencyMs");
          }
        }
      }

      if (Object.prototype.hasOwnProperty.call(req, "sortOrder") && req["sortOrder"] !== null) {
        const so = getIntField(req, "sortOrder");
        if (so !== undefined && so !== sortOrder) {
          sortOrder = so;
          syncChanged = true;
          changedFields.push("sortOrder");
        }
      }

      if (Object.prototype.hasOwnProperty.call(req, "protocolType")) {
        const nextPT =
          req["protocolType"] === null
            ? null
            : trimOptionalString(getStringField(req, "protocolType"));
        if (nextPT !== protocolType) {
          protocolType = nextPT;
          syncChanged = true;
          protocolSourceChanged = true;
          changedFields.push("protocolType");
        }
      }

      if (Object.prototype.hasOwnProperty.call(req, "endpointHost")) {
        const nextHost =
          req["endpointHost"] === null
            ? null
            : trimOptionalString(getStringField(req, "endpointHost"));
        if (nextHost !== endpointHost) {
          endpointHost = nextHost;
          syncChanged = true;
          changedFields.push("endpointHost");
        }
      }

      if (Object.prototype.hasOwnProperty.call(req, "endpointPort")) {
        let nextPort: number | null = endpointPort;
        if (req["endpointPort"] === null) {
          nextPort = null;
        } else {
          const ep = getIntField(req, "endpointPort");
          if (ep === undefined) {
            return {
              kind: "error",
              status: 400,
              code: "bad_request",
              message: "节点端口有效范围为 1–65535",
            };
          }
          if (ep === 0) {
            nextPort = null;
          } else if (ep < 1 || ep > 65535) {
            return {
              kind: "error",
              status: 400,
              code: "bad_request",
              message: "节点端口有效范围为 1–65535",
            };
          } else {
            nextPort = ep;
          }
        }
        if (nextPort !== endpointPort) {
          endpointPort = nextPort;
          syncChanged = true;
          changedFields.push("endpointPort");
        }
      }

      const clearWG = getBooleanField(req, "clearWireGuardConfig") ?? false;
      const reqWG = getStringField(req, "wireGuardConfig");
      if (clearWG) {
        if (wgConfig !== "") {
          wgConfig = "";
          syncChanged = true;
          protocolSourceChanged = true;
          changedFields.push("wireGuardConfig");
        }
      } else if (reqWG !== undefined && stripBom(reqWG).trim() !== "") {
        const cleaned = stripBom(reqWG);
        const wgErr = validateWireGuardConfig(cleaned);
        if (wgErr) {
          return {
            kind: "error",
            status: 400,
            code: "bad_request",
            message: wgErr,
          };
        }
        if (cleaned !== wgConfig) {
          wgConfig = cleaned;
          syncChanged = true;
          protocolSourceChanged = true;
          changedFields.push("wireGuardConfig");
        }
      }

      const clearExtra = getBooleanField(req, "clearExtraProxiesYAML") ?? false;
      const reqExtra = getStringField(req, "extraProxiesYAML");
      if (clearExtra) {
        if (extraYAML !== null) {
          extraYAML = null;
          syncChanged = true;
          protocolSourceChanged = true;
          changedFields.push("extraProxiesYAML");
        }
      } else if (reqExtra !== undefined && stripBom(reqExtra).trim() !== "") {
        const check = validateExtraProxiesYAML(reqExtra);
        if (!check.ok) {
          return {
            kind: "error",
            status: 400,
            code: "bad_request",
            message: check.error,
          };
        }
        const cleaned = stripBom(reqExtra);
        if (cleaned !== extraYAML) {
          extraYAML = cleaned;
          syncChanged = true;
          protocolSourceChanged = true;
          changedFields.push("extraProxiesYAML");
        }
      }

      const clearRelay = getBooleanField(req, "clearRelay") ?? false;
      if (clearRelay) {
        if (relayObj !== null) {
          relayObj = null;
          syncChanged = true;
          changedFields.push("relay");
        }
      } else if (req["relay"] !== undefined && req["relay"] !== null) {
        const relayInput = parseRelayInput(req["relay"]);
        if (relayInput === "invalid" || relayInput === null) {
          return {
            kind: "error",
            status: 400,
            code: "bad_request",
            message: "SSH 中继配置格式无效",
          };
        }
        const relayErr = validateRelayConfig(relayInput);
        if (relayErr) {
          return {
            kind: "error",
            status: 400,
            code: "bad_request",
            message: relayErr,
          };
        }
        if (JSON.stringify(relayInput) !== JSON.stringify(relayObj)) {
          relayObj = relayInput;
          syncChanged = true;
          changedFields.push("relay");
        }
      }

      const hasWG = wgConfig.trim() !== "";
      const hasExtra = extraYAML !== null && extraYAML.trim() !== "";
      if (!hasWG && !hasExtra) {
        return {
          kind: "error",
          status: 400,
          code: "bad_request",
          message: "WireGuard 配置与附加代理 YAML 至少需保留其一",
        };
      }

      const reqProtocols = getStringArrayField(req, "protocols");
      if (reqProtocols !== undefined) {
        let nextProtos = cleanProtocols(reqProtocols);
        if (nextProtos.length === 0) {
          nextProtos = inferProtocols(wgConfig, extraYAML, protocolType);
        }
        if (JSON.stringify(nextProtos) !== JSON.stringify(protocols)) {
          protocols = nextProtos;
          syncChanged = true;
          changedFields.push("protocols");
        }
      } else if (protocolSourceChanged) {
        protocols = inferProtocols(wgConfig, extraYAML, protocolType);
      }

      const relayJsonStr = relayObj ? JSON.stringify(relayObj) : null;
      const updRes = await tx.query<NodeRow>(
        `UPDATE nodes
         SET name = $2, region_code = $3, server_label = $4, exit_ip = $5, status = $6,
             latency_ms = $7, protocols = $8, wireguard_config = $9, extra_proxies_yaml = $10,
             protocol_type = $11, endpoint_host = $12, endpoint_port = $13, relay_json = $14::jsonb,
             sort_order = $15, updated_at = NOW()
         WHERE id = $1
         RETURNING ${NODE_SELECT_COLS}`,
        [
          nodeId,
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
        ]
      );
      const updated = updRes.rows[0]!;

      let affectedUsers = 0;
      if (syncChanged) {
        const syncRes = await tx.query(
          `UPDATE users
           SET sync_version = sync_version + 1, updated_at = NOW()
           WHERE id IN (SELECT user_id FROM user_nodes WHERE node_id = $1)`,
          [nodeId]
        );
        affectedUsers = syncRes.rowCount;
      }

      const cntRes = await tx.query<{ cnt: number | string }>(
        `SELECT COUNT(*)::INT AS cnt FROM user_nodes WHERE node_id = $1`,
        [nodeId]
      );
      const assigned = Number(cntRes.rows[0]?.cnt ?? 0);

      await writeAuditLog(tx, {
        actorUserId: admin.id,
        actorType: "admin",
        actorName: admin.username,
        action: "admin.node_updated",
        targetType: "node",
        targetId: nodeId,
        detail: {
          name: updated.name,
          changedFields,
          status: updated.status,
          affectedUsers,
        },
      });

      return {
        kind: "ok",
        node: nodeToAdminView(updated, assigned),
        affectedUsers,
      };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "更新节点失败");
  }

  if (outcome.kind === "error") {
    return jsonError(c, outcome.status, outcome.code, outcome.message);
  }

  const probePayload: NodeProbeCachePayload = {
    nodeId: outcome.node.id,
    status: outcome.node.status,
    latencyMs: outcome.node.latencyMs,
    exitIP: outcome.node.exitIP,
    updatedAt: outcome.node.updatedAt,
  };
  await Promise.all([
    pgCacheSet(
      db,
      nodeProbeCacheKey(outcome.node.id),
      CACHE_NS_NODE_PROBE,
      probePayload,
      CACHE_TTL_NODE_PROBE_SEC
    ),
    pgCacheInvalidateNamespaces(db, [
      CACHE_NS_BOOTSTRAP,
      CACHE_NS_CLIENT_SYNC,
    ]),
  ]);

  return jsonOk(
    c,
    { node: outcome.node, affectedUsers: outcome.affectedUsers },
    200
  );
}

// DELETE /api/v1/admin/nodes/:id
export async function handleAdminDeleteNode(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const nodeId = (c.req.param("id") ?? "").trim();
  const nodeIdErr = validateNodeId(nodeId);
  if (nodeIdErr) {
    return jsonError(c, 400, "bad_request", nodeIdErr);
  }

  const db = services.getDb();
  const admin = auth.admin;

  type DelNodeOutcome = { kind: "not_found" } | { kind: "ok" };

  let outcome: DelNodeOutcome;
  try {
    outcome = await db.withTransaction<DelNodeOutcome>(async (tx) => {
      const selRes = await tx.query<{ name: string }>(
        `SELECT name FROM nodes WHERE id = $1 FOR UPDATE`,
        [nodeId]
      );
      const found = selRes.rows[0];
      if (!found) {
        return { kind: "not_found" };
      }

      await tx.query(
        `UPDATE users
         SET sync_version = sync_version + 1, updated_at = NOW()
         WHERE id IN (SELECT user_id FROM user_nodes WHERE node_id = $1)`,
        [nodeId]
      );

      await tx.query(`DELETE FROM nodes WHERE id = $1`, [nodeId]);

      await writeAuditLog(tx, {
        actorUserId: admin.id,
        actorType: "admin",
        actorName: admin.username,
        action: "admin.node_deleted",
        targetType: "node",
        targetId: nodeId,
        detail: { name: found.name },
      });

      return { kind: "ok" };
    });
  } catch {
    return jsonError(c, 500, "internal_error", "删除节点失败");
  }

  if (outcome.kind === "not_found") {
    return jsonError(c, 404, "not_found", "节点不存在");
  }

  await Promise.all([
    pgCacheDeleteKey(db, nodeProbeCacheKey(nodeId)),
    pgCacheInvalidateNamespaces(db, [
      CACHE_NS_BOOTSTRAP,
      CACHE_NS_CLIENT_SYNC,
    ]),
  ]);

  return jsonOk(c, { ok: true }, 200);
}

// GET /api/v1/admin/audit?limit=50
export async function handleAdminAudit(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  let limit = 50;
  const rawLimit = (c.req.query("limit") ?? "").trim();
  if (rawLimit !== "") {
    const parsed = Number.parseInt(rawLimit, 10);
    if (Number.isInteger(parsed)) {
      if (parsed < 1) {
        limit = 1;
      } else if (parsed > 200) {
        limit = 200;
      } else {
        limit = parsed;
      }
    }
  }

  const db = services.getDb();
  try {
    const res = await db.query<AuditLogRow>(
      `SELECT id, actor_user_id, actor_type, actor_name, action, target_type, target_id, detail, created_at
       FROM audit_logs
       ORDER BY created_at DESC, id DESC
       LIMIT $1`,
      [limit]
    );
    const logs = res.rows.map(auditRowToView);
    return jsonOk(c, { logs }, 200);
  } catch {
    return jsonError(c, 500, "internal_error", "查询审计日志失败");
  }
}

// GET /api/v1/admin/sessions
export async function handleAdminListSessions(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const db = services.getDb();
  try {
    const res = await db.query<{
      id: string;
      admin_id: string;
      user_agent: string;
      ip_address: string;
      expires_at: Date | string;
      last_seen_at: Date | string;
      created_at: Date | string;
      admin_username: string;
      admin_email: string;
    }>(
      `SELECT s.id, s.admin_id, s.user_agent, s.ip_address,
              s.expires_at, s.last_seen_at, s.created_at,
              a.username AS admin_username, a.email AS admin_email
       FROM admin_sessions s
       JOIN admins a ON a.id = s.admin_id
       WHERE s.revoked_at IS NULL AND s.expires_at > NOW()
       ORDER BY s.last_seen_at DESC, s.created_at DESC`
    );

    const sessions: AdminSessionView[] = res.rows.map((row) => ({
      id: row.id,
      adminId: row.admin_id,
      adminUsername: row.admin_username,
      adminEmail: row.admin_email,
      userAgent: row.user_agent,
      ipAddress: row.ip_address,
      expiresAt: formatRFC3339(row.expires_at),
      lastSeenAt: formatRFC3339(row.last_seen_at),
      createdAt: formatRFC3339(row.created_at),
      isCurrent: auth.sessionId !== null && row.id === auth.sessionId,
    }));

    return jsonOk(c, { sessions }, 200);
  } catch {
    return jsonError(c, 500, "internal_error", "查询管理员会话失败");
  }
}

// DELETE /api/v1/admin/sessions/:id
export async function handleAdminRevokeSession(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const sessionId = (c.req.param("id") ?? "").trim();
  if (!isValidUUID(sessionId)) {
    return jsonError(c, 400, "bad_request", "无效的会话 ID");
  }

  const db = services.getDb();
  try {
    const res = await db.query<{ id: string; admin_id: string }>(
      `UPDATE admin_sessions
       SET revoked_at = NOW()
       WHERE id = $1 AND revoked_at IS NULL
       RETURNING id, admin_id`,
      [sessionId]
    );
    if (res.rowCount === 0) {
      return jsonError(c, 404, "not_found", "未找到可吊销的活跃会话");
    }

    const isCurrent = auth.sessionId !== null && auth.sessionId === sessionId;
    await writeAuditLog(db, {
      actorUserId: auth.admin.id,
      actorType: "admin",
      actorName: auth.admin.username,
      action: "admin.session_revoked",
      targetType: "admin_session",
      targetId: sessionId,
      detail: {
        adminId: res.rows[0]?.admin_id ?? "",
        isCurrent,
      },
    });

    await pgCacheInvalidateNamespaces(db, [CACHE_NS_BOOTSTRAP]);

    const response = jsonOk(c, { ok: true }, 200);
    if (isCurrent) {
      response.headers.append("Set-Cookie", buildAdminSessionCookie(c, "", 0));
    }
    return response;
  } catch {
    return jsonError(c, 500, "internal_error", "吊销管理员会话失败");
  }
}

// GET /api/v1/admin/cache/stats
export async function handleAdminCacheStats(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const db = services.getDb();
  try {
    const [nsRes, sessRes] = await Promise.all([
      db.query<{
        namespace: string;
        total: number | string;
        active: number | string;
        expired: number | string;
      }>(
        `SELECT namespace,
                COUNT(*)::INT AS total,
                COUNT(*) FILTER (WHERE expires_at > NOW())::INT AS active,
                COUNT(*) FILTER (WHERE expires_at <= NOW())::INT AS expired
         FROM app_cache
         GROUP BY namespace
         ORDER BY namespace ASC`
      ),
      db.query<{ cnt: number | string }>(
        `SELECT COUNT(*)::INT AS cnt
         FROM admin_sessions
         WHERE revoked_at IS NULL AND expires_at > NOW()`
      ),
    ]);

    const namespaces: CacheNamespaceStat[] = [];
    let totalEntries = 0;
    let activeEntries = 0;
    let expiredEntries = 0;
    for (const row of nsRes.rows) {
      const total = Number(row.total ?? 0);
      const active = Number(row.active ?? 0);
      const expired = Number(row.expired ?? 0);
      totalEntries += total;
      activeEntries += active;
      expiredEntries += expired;
      namespaces.push({
        namespace: row.namespace,
        total,
        active,
        expired,
      });
    }

    const stats: CacheStatsView = {
      totalEntries,
      activeEntries,
      expiredEntries,
      activeAdminSessions: Number(sessRes.rows[0]?.cnt ?? 0),
      namespaces,
    };

    return jsonOk(c, stats, 200);
  } catch {
    return jsonError(c, 500, "internal_error", "查询缓存统计失败");
  }
}

// DELETE /api/v1/admin/cache?namespace=...
export async function handleAdminPurgeCache(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const namespace = (c.req.query("namespace") ?? "").trim();
  if (namespace.length > 64) {
    return jsonError(c, 400, "bad_request", "缓存命名空间名称过长");
  }

  const db = services.getDb();
  try {
    let deleted = 0;
    if (namespace) {
      const res = await db.query(
        `DELETE FROM app_cache WHERE namespace = $1`,
        [namespace]
      );
      deleted = res.rowCount;
    } else {
      const res = await db.query(`DELETE FROM app_cache`);
      deleted = res.rowCount;
    }

    await writeAuditLog(db, {
      actorUserId: auth.admin.id,
      actorType: "admin",
      actorName: auth.admin.username,
      action: "admin.cache_cleared",
      targetType: "cache",
      targetId: namespace || "all",
      detail: {
        namespace: namespace || null,
        deleted,
      },
    });

    return jsonOk(
      c,
      {
        ok: true,
        deleted,
        namespace: namespace || null,
      },
      200
    );
  } catch {
    return jsonError(c, 500, "internal_error", "清理缓存失败");
  }
}
