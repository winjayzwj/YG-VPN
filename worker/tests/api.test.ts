import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import {
  ADMIN_SESSION_PREFIX,
  ADMIN_SESSION_TTL_SEC,
  TokenManager,
  hashPassword,
  hashPasswordScrypt,
  hashSessionToken,
} from "../src/crypto.js";
import { ensureExtendedSchema } from "../src/db.js";
import {
  fetchRemoteSubscription,
  parseClashSubscriptionYaml,
  parseSubscriptionUserinfo,
  validateSubscriptionUrl,
} from "../src/handlers/subscriptions.js";
import { createNodeAgentClient } from "../src/node-agent.js";
import {
  extractNodeProbeTargets,
  extractSubscriptionProxies,
  isPublicProbeHost,
  type TcpProbeFn,
} from "../src/node-probe.js";
import type { NodeRow, WorkerEnv } from "../src/types.js";
import { InMemoryControlPlaneDb } from "./mock-db.js";

const BASE_URL = "https://vpn-control.example.com";
const SAMPLE_WG = `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.66.66.2/32
[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
Endpoint = [2600:3c18::2000:c6ff:fe03:d12c]:51820
AllowedIPs = 0.0.0.0/0`;

const SAMPLE_EXTRA_YAML = `  - name: "SG Hysteria2"
    type: hysteria2
    server: 203.0.113.10
    port: 443`;

function makeHarness(
  envOverrides: Partial<WorkerEnv> = {},
  extraOpts: { subscriptionFetch?: typeof fetch; probeTcp?: TcpProbeFn } = {}
) {
  let nowMs = Date.parse("2026-12-06T12:00:00Z");
  const now = () => new Date(nowMs);
  const advanceMs = (delta: number) => {
    nowMs += delta;
  };

  const db = new InMemoryControlPlaneDb(now);
  const agentCalls: Array<{
    url: string;
    method: string;
    headers: Record<string, string>;
    body: string | undefined;
  }> = [];

  const env: WorkerEnv = {
    YG_TOKEN_SECRET: "yg-test-token-secret-at-least-32-chars!!",
    ADMIN_BOOTSTRAP_TOKEN: "bootstrap-one-time-token-123456",
    ...envOverrides,
  };

  const app = createApp({
    createDb: () => db,
    closeDbPerRequest: false,
    now,
    enableRequestLogs: false,
    subscriptionFetch: extraOpts.subscriptionFetch,
    probeTcp: extraOpts.probeTcp,
    createAgent: (e) =>
      createNodeAgentClient(e, {
        nowFn: now,
        fetchFn: async (input, init) => {
          agentCalls.push({
            url: String(input),
            method: init?.method ?? "GET",
            headers: (init?.headers as Record<string, string>) ?? {},
            body: typeof init?.body === "string" ? init.body : undefined,
          });
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        },
      }),
  });

  async function req(
    method: string,
    path: string,
    opts?: {
      token?: string;
      headers?: Record<string, string>;
      body?: unknown;
    }
  ): Promise<{ status: number; json: Record<string, unknown>; headers: Headers }> {
    const headers: Record<string, string> = { ...(opts?.headers ?? {}) };
    if (opts?.token) {
      headers["Authorization"] = `Bearer ${opts.token}`;
    }
    let bodyStr: string | undefined;
    if (opts?.body !== undefined) {
      headers["Content-Type"] = "application/json";
      bodyStr = JSON.stringify(opts.body);
    }
    const res = await app.fetch(
      new Request(`${BASE_URL}${path}`, {
        method,
        headers,
        body: bodyStr,
      }),
      env
    );
    const text = await res.text();
    const json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
    return { status: res.status, json, headers: res.headers };
  }

  return { app, db, env, now, advanceMs, req, agentCalls };
}

describe("Cloudflare Worker Control Plane API", () => {
  it.each([
    ["Windows 10.0.22631 (amd64)", "windows"],
    ["Windows 10.0.26100 (arm64)", "windows"],
    ["macOS 15.2", "macos"],
  ])("identifies older clients reporting %s on login and refresh", async (osVersion, platform) => {
    const h = makeHarness();
    const tokens = new TokenManager(h.env.YG_TOKEN_SECRET!, h.now);
    const password = "MemberPassword123!";
    h.db.state.users.push({
      id: "11111111-1111-4111-8111-111111111111",
      username: "legacy",
      email: "legacy@example.com",
      role: "member",
      is_admin: false,
      status: "active",
      password_hash: await hashPassword(password),
      max_devices: 1,
      expires_at: null,
      sync_version: 1,
      failed_login_attempts: 0,
      locked_until: null,
      avatar_id: "",
      created_at: h.now().toISOString(),
      updated_at: h.now().toISOString(),
    });
    const login = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "legacy", password, osVersion, deviceFingerprint: "same-device" },
    });
    expect(login.status).toBe(200);
    const audit = h.db.state.auditLogs.find((log) => log.action === "auth.login");
    expect(audit?.detail).toMatchObject({ clientType: platform });
    const expectedAccess = { kind: "ok", value: { typ: platform } };
    const expectedRefresh = { kind: "ok", value: { platform } };
    expect(tokens.verifyAccessToken(String(login.json.accessToken))).toMatchObject(expectedAccess);
    expect(tokens.validateRefreshToken(String(login.json.refreshToken))).toMatchObject(expectedRefresh);

    // Previously deployed Workers issued macOS refresh tokens to both clients.
    const legacy = tokens.generateRefreshToken(3600, "macos");
    h.db.state.devices[0]!.refresh_token_hash = legacy.hash;
    const refreshed = await h.req("POST", "/api/v1/auth/refresh", {
      body: { refreshToken: legacy.token },
    });
    expect(refreshed.status).toBe(200);
    expect(tokens.verifyAccessToken(String(refreshed.json.accessToken))).toMatchObject(expectedAccess);
    expect(tokens.validateRefreshToken(String(refreshed.json.refreshToken))).toMatchObject(expectedRefresh);
  });

  it("reports health status and handles DB outage gracefully", async () => {
    const h = makeHarness();
    const ok = await h.req("GET", "/api/v1/health");
    expect(ok.status).toBe(200);
    expect(ok.json["ok"]).toBe(true);
    expect(ok.json["db"]).toBe("connected");
    expect(ok.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(ok.headers.get("X-Frame-Options")).toBe("DENY");
    expect(ok.headers.get("Cache-Control")).toBe("no-store");

    h.db.pingFails = true;
    const down = await h.req("GET", "/api/v1/health");
    expect(down.status).toBe(503);
    expect(down.json["ok"]).toBe(false);
    expect(down.json["db"]).toBe("disconnected");
  });

  it("supports idempotent bootstrap-init only on empty admins table", async () => {
    const h = makeHarness();

    // Wrong token rejected
    const badTok = await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": "wrong-token" },
      body: { username: "admin", email: "admin@example.com", password: "AdminPassword!1" },
    });
    expect(badTok.status).toBe(401);

    // First init succeeds
    const created = await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: { username: "admin", email: "admin@example.com", password: "AdminPassword!1" },
    });
    expect(created.status).toBe(201);
    const createdUser = created.json["user"] as Record<string, unknown>;
    expect(createdUser["isAdmin"]).toBe(true);
    expect(createdUser["accountType"]).toBe("admin");

    // Stored in admins table (NOT users), hash uses pbkdf2$sha256$100000
    expect(h.db.state.admins).toHaveLength(1);
    expect(h.db.state.users).toHaveLength(0);
    expect(h.db.state.admins[0]!.password_hash.startsWith("pbkdf2$sha256$100000$")).toBe(true);

    // Second call rejected with 409 already_initialized
    const second = await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: { username: "admin2", email: "admin2@example.com", password: "AdminPassword!2" },
    });
    expect(second.status).toBe(409);
    expect((second.json["error"] as Record<string, unknown>)["code"]).toBe("already_initialized");
  });

  it("verifies Go scrypt admin passwords, enforces 5-attempt 15m lockout, updates last_login_at, and unlocks after expiry", async () => {
    const h = makeHarness();
    const goScryptHash = await hashPasswordScrypt("GoCreatedPass#2026");

    h.db.state.admins.push({
      id: "11111111-1111-4111-8111-111111111111",
      username: "go_admin",
      email: "goadmin@example.com",
      role: "管理员",
      status: "active",
      password_hash: goScryptHash,
      failed_login_attempts: 0,
      locked_until: null,
      last_login_at: null,
      created_at: h.now().toISOString(),
      updated_at: h.now().toISOString(),
    });

    // 4 wrong attempts return 401 with remainingAttempts
    for (let i = 1; i <= 4; i++) {
      const fail = await h.req("POST", "/api/v1/auth/login", {
        body: {
          identifier: "go_admin",
          password: "wrong-password",
          clientType: "web-admin",
        },
      });
      expect(fail.status).toBe(401);
      const err = fail.json["error"] as Record<string, unknown>;
      expect(err["code"]).toBe("invalid_credentials");
      expect(err["remainingAttempts"]).toBe(5 - i);
    }

    // 5th wrong attempt locks account for 15 minutes
    const fifth = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "go_admin",
        password: "wrong-password",
        clientType: "web-admin",
      },
    });
    expect(fifth.status).toBe(429);
    expect((fifth.json["error"] as Record<string, unknown>)["code"]).toBe("account_locked");

    // Even correct password is rejected while locked
    const whileLocked = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "go_admin",
        password: "GoCreatedPass#2026",
        clientType: "web-admin",
      },
    });
    expect(whileLocked.status).toBe(429);

    // Advance 15 minutes + 1s -> login succeeds using Go scrypt hash
    h.advanceMs(15 * 60 * 1000 + 1000);
    const ok = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "goadmin@example.com",
        password: "GoCreatedPass#2026",
        clientType: "web-admin",
      },
    });
    expect(ok.status).toBe(200);
    expect(typeof ok.json["accessToken"]).toBe("string");
    expect(String(ok.json["accessToken"]).startsWith(ADMIN_SESSION_PREFIX)).toBe(true);
    expect(typeof ok.json["sessionId"]).toBe("string");
    expect(ok.json["expiresIn"]).toBe(ADMIN_SESSION_TTL_SEC);
    expect(ok.json["refreshToken"]).toBe("");
    expect(ok.json["device"]).toBeNull();
    const okUser = ok.json["user"] as Record<string, unknown>;
    expect(okUser["isAdmin"]).toBe(true);
    expect(okUser["accountType"]).toBe("admin");
    expect(typeof okUser["lastLoginAt"]).toBe("string");
    expect(h.db.state.admins[0]!.failed_login_attempts).toBe(0);
    expect(h.db.state.admins[0]!.locked_until).toBeNull();
    expect(h.db.state.admins[0]!.last_login_at).not.toBeNull();
  });

  it("supports JWT_SECRET fallback when YG_TOKEN_SECRET is unset", async () => {
    const h = makeHarness({
      YG_TOKEN_SECRET: undefined,
      JWT_SECRET: "fallback-jwt-secret-at-least-32-chars!",
    });
    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: { username: "admin", email: "admin@example.com", password: "AdminPassword!1" },
    });
    const login = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "admin", password: "AdminPassword!1", clientType: "web-admin" },
    });
    expect(login.status).toBe(200);
    const boot = await h.req("GET", "/api/v1/admin/bootstrap", {
      token: String(login.json["accessToken"]),
    });
    expect(boot.status).toBe(200);
  });

  it("runs full admin node/account lifecycle, sync_version increments, client sync, device quota, revocation, and audit logs", async () => {
    const h = makeHarness({
      NODE_AGENT_URL: "https://node-agent.internal",
      NODE_AGENT_SECRET: "shared-node-agent-hmac-secret",
    });

    // 1. Bootstrap admin & login
    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: { username: "admin", email: "admin@example.com", password: "AdminPassword!1" },
    });
    const adminLogin = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "admin", password: "AdminPassword!1", clientType: "web-admin" },
    });
    const adminToken = String(adminLogin.json["accessToken"]);

    // 2. Create 2 nodes (online WG + offline Hy2)
    const n1 = await h.req("POST", "/api/v1/admin/nodes", {
      token: adminToken,
      body: {
        id: "tokyo3-001",
        name: "Japan 01",
        regionCode: "jp",
        exitIP: "172.237.6.124",
        wireGuardConfig: SAMPLE_WG,
        sortOrder: 1,
      },
    });
    expect(n1.status).toBe(201);
    const n1View = n1.json["node"] as Record<string, unknown>;
    expect(n1View["hasWireGuard"]).toBe(true);
    expect(n1View["wireGuardConfig"]).toBeUndefined();
    expect(n1View["protocols"]).toEqual(["WireGuard"]);
    expect(n1View["endpointHost"]).toBe("2600:3c18::2000:c6ff:fe03:d12c");
    expect(n1View["endpointPort"]).toBe(51820);

    const n2 = await h.req("POST", "/api/v1/admin/nodes", {
      token: adminToken,
      body: {
        id: "sg-002",
        name: "Singapore 02",
        regionCode: "sg",
        status: "offline",
        extraProxiesYAML: SAMPLE_EXTRA_YAML,
        sortOrder: 2,
      },
    });
    expect(n2.status).toBe(201);
    const n2View = n2.json["node"] as Record<string, unknown>;
    expect(n2View["hasExtraProxies"]).toBe(true);
    expect(n2View["extraProxiesYAML"]).toBeUndefined();
    expect(n2View["protocols"]).toEqual(["Hysteria2"]);

    // 3. Create member account with maxDevices = 1 and node tokyo3-001
    const accRes = await h.req("POST", "/api/v1/admin/accounts", {
      token: adminToken,
      body: {
        username: "alice",
        email: "alice@example.com",
        maxDevices: 1,
        nodeIds: ["tokyo3-001"],
      },
    });
    expect(accRes.status).toBe(201);
    const generatedPassword = String(accRes.json["generatedPassword"]);
    expect(generatedPassword).toBe("123456");
    const alice = accRes.json["account"] as Record<string, unknown>;
    const aliceId = String(alice["id"]);
    expect(alice["syncVersion"]).toBe(1);
    expect(alice["defaultNodeId"]).toBe("tokyo3-001");

    // 4. PUT grant second node -> increments sync_version to 2
    const grantRes = await h.req(
      "PUT",
      `/api/v1/admin/accounts/${aliceId}/nodes/sg-002`,
      {
        token: adminToken,
        body: { isDefault: false },
      }
    );
    expect(grantRes.status).toBe(200);
    expect(grantRes.json["syncVersion"]).toBe(2);
    expect(grantRes.json["nodeIds"]).toEqual(["tokyo3-001", "sg-002"]);

    // 5. Alice logs in on macOS device #1 (with wgPublicKey to exercise node agent PUT push)
    const macLogin = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "alice",
        password: generatedPassword,
        clientType: "macos",
        deviceFingerprint: "mac-fp-001",
        deviceName: "Alice MacBook Pro",
        osVersion: "macOS 15.2",
        wgPublicKey: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
      },
    });
    expect(macLogin.status).toBe(200);
    const macAccess = String(macLogin.json["accessToken"]);
    const macRefresh = String(macLogin.json["refreshToken"]);
    const dev1 = macLogin.json["device"] as Record<string, unknown>;
    expect(dev1["tunnelIP"]).toBe("10.66.66.2");
    expect(dev1["isCurrent"]).toBe(true);

    // Node agent received signed PUT peer
    expect(agentCallsCount(h.agentCalls, "PUT")).toBe(1);
    expect(h.agentCalls[0]!.headers["X-YG-Signature"]).toMatch(/^[0-9a-f]{64}$/);

    // 6. Second device exceeds maxDevices=1 quota
    const macLogin2 = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "alice",
        password: generatedPassword,
        clientType: "macos",
        deviceFingerprint: "mac-fp-002",
        deviceName: "Alice Mac Mini",
      },
    });
    expect(macLogin2.status).toBe(403);
    expect((macLogin2.json["error"] as Record<string, unknown>)["code"]).toBe(
      "device_quota_exceeded"
    );

    // 7. Non-admin blocked from admin endpoints
    const forbidden = await h.req("GET", "/api/v1/admin/bootstrap", {
      token: macAccess,
    });
    expect(forbidden.status).toBe(403);

    // 8. Client sync returns only non-offline authorized nodes (sg-002 is offline -> filtered out)
    const sync1 = await h.req("GET", "/api/v1/client/sync", { token: macAccess });
    expect(sync1.status).toBe(200);
    expect(sync1.json["syncVersion"]).toBe(2);
    const syncNodes = sync1.json["nodes"] as Array<Record<string, unknown>>;
    expect(syncNodes).toHaveLength(1);
    expect(syncNodes[0]!["id"]).toBe("tokyo3-001");
    expect(syncNodes[0]!["wireGuardConfig"]).toBe(SAMPLE_WG);
    expect(syncNodes[0]!["isDefault"]).toBe(true);

    // 9. Bring sg-002 online via PATCH node -> increments Alice's syncVersion to 3
    const patchNode = await h.req("PATCH", "/api/v1/admin/nodes/sg-002", {
      token: adminToken,
      body: { status: "online" },
    });
    expect(patchNode.status).toBe(200);

    const sync2 = await h.req("GET", "/api/v1/client/sync", { token: macAccess });
    expect(sync2.status).toBe(200);
    expect(sync2.json["syncVersion"]).toBe(3);
    expect((sync2.json["nodes"] as unknown[]).length).toBe(2);

    // 10. DELETE revoke node -> increments syncVersion to 4
    const revokeNode = await h.req(
      "DELETE",
      `/api/v1/admin/accounts/${aliceId}/nodes/sg-002`,
      { token: adminToken }
    );
    expect(revokeNode.status).toBe(200);
    expect(revokeNode.json["syncVersion"]).toBe(4);
    expect(revokeNode.json["nodeIds"]).toEqual(["tokyo3-001"]);

    // 11. Refresh token rotation: old token becomes invalid after use
    const refreshed = await h.req("POST", "/api/v1/auth/refresh", {
      body: { refreshToken: macRefresh },
    });
    expect(refreshed.status).toBe(200);
    const newRefresh = String(refreshed.json["refreshToken"]);
    const newAccess = String(refreshed.json["accessToken"]);
    expect(newRefresh).not.toBe(macRefresh);

    const replayOld = await h.req("POST", "/api/v1/auth/refresh", {
      body: { refreshToken: macRefresh },
    });
    expect(replayOld.status).toBe(401);

    // 12. Admin revokes Alice's device -> triggers node agent DELETE & invalidates access token
    const revokeDev = await h.req(
      "DELETE",
      `/api/v1/admin/accounts/${aliceId}/devices/${String(dev1["id"])}`,
      { token: adminToken }
    );
    expect(revokeDev.status).toBe(200);
    expect(agentCallsCount(h.agentCalls, "DELETE")).toBe(1);

    const syncAfterRevoke = await h.req("GET", "/api/v1/client/sync", {
      token: newAccess,
    });
    expect(syncAfterRevoke.status).toBe(401);
    expect((syncAfterRevoke.json["error"] as Record<string, unknown>)["code"]).toBe(
      "token_expired"
    );

    // 13. Admin bootstrap & audit logs reflect operations (admins isolated from VPN accounts)
    const boot = await h.req("GET", "/api/v1/admin/bootstrap", {
      token: adminToken,
    });
    expect(boot.status).toBe(200);
    const stats = boot.json["stats"] as Record<string, unknown>;
    expect(stats["totalAccounts"]).toBe(1);
    expect(stats["totalAdmins"]).toBe(1);
    expect(stats["totalNodes"]).toBe(2);
    expect(stats["onlineNodes"]).toBe(2);
    expect(stats["maintenanceNodes"]).toBe(0);
    expect(stats["offlineNodes"]).toBe(0);
    expect((boot.json["admins"] as unknown[]).length).toBe(1);
    expect((boot.json["accounts"] as unknown[]).length).toBe(1);
    const bootCurrentUser = boot.json["currentUser"] as Record<string, unknown>;
    expect(bootCurrentUser["accountType"]).toBe("admin");
    expect(bootCurrentUser["isAdmin"]).toBe(true);

    const audit = await h.req("GET", "/api/v1/admin/audit?limit=20", {
      token: adminToken,
    });
    expect(audit.status).toBe(200);
    const logs = audit.json["logs"] as Array<Record<string, unknown>>;
    expect(logs.length).toBeGreaterThanOrEqual(7);
    const actions = logs.map((l) => l["action"]);
    expect(actions).toContain("admin.account_created");
    expect(actions).toContain("admin.node_created");
    expect(actions).toContain("admin.account_node_granted");
    expect(actions).toContain("admin.account_node_revoked");
    expect(actions).toContain("admin.device_revoked");

    // 14. Admin delete node & account
    const delNode = await h.req("DELETE", "/api/v1/admin/nodes/sg-002", {
      token: adminToken,
    });
    expect(delNode.status).toBe(200);

    const delAcc = await h.req("DELETE", `/api/v1/admin/accounts/${aliceId}`, {
      token: adminToken,
    });
    expect(delAcc.status).toBe(200);
  });

  it("returns JSON 404/405 on unmatched API paths and silently skips node agent when unconfigured", async () => {
    const h = makeHarness();

    const notFound = await h.req("GET", "/api/v1/does-not-exist");
    expect(notFound.status).toBe(404);
    expect((notFound.json["error"] as Record<string, unknown>)["code"]).toBe("not_found");

    const badMethod = await h.req("DELETE", "/api/v1/health");
    expect(badMethod.status).toBe(405);
    expect((badMethod.json["error"] as Record<string, unknown>)["code"]).toBe("bad_request");

    expect(h.agentCalls).toHaveLength(0);
  });

  it("handles client logout, client self-revoke device, account disable revocation, CORS, and ASSETS fallback", async () => {
    const assetRequests: string[] = [];
    const h = makeHarness({
      YG_CORS_ORIGIN: "https://admin.example.com",
      NODE_AGENT_URL: "https://node-agent.internal",
      NODE_AGENT_SECRET: "shared-node-agent-hmac-secret",
      ASSETS: {
        async fetch(input) {
          const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
          assetRequests.push(url);
          return new Response("<html>ok</html>", {
            status: 200,
            headers: { "Content-Type": "text/html; charset=utf-8" },
          });
        },
      },
    });

    // CORS preflight
    const preflight = await h.app.fetch(
      new Request(`${BASE_URL}/api/v1/auth/login`, {
        method: "OPTIONS",
        headers: { Origin: "https://admin.example.com" },
      }),
      h.env
    );
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get("Access-Control-Allow-Origin")).toBe(
      "https://admin.example.com"
    );

    // Non-API path forwarded to ASSETS
    const spaRes = await h.app.fetch(
      new Request(`${BASE_URL}/dashboard`, { method: "GET" }),
      h.env
    );
    expect(spaRes.status).toBe(200);
    expect(assetRequests).toEqual([`${BASE_URL}/dashboard`]);

    // Bootstrap admin & create member with 3 devices
    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: { username: "admin", email: "admin@example.com", password: "AdminPassword!1" },
    });
    const adminLogin = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "admin", password: "AdminPassword!1", clientType: "web-admin" },
    });
    const adminToken = String(adminLogin.json["accessToken"]);

    const bobRes = await h.req("POST", "/api/v1/admin/accounts", {
      token: adminToken,
      body: {
        username: "bob",
        email: "bob@example.com",
        password: "BobPassword!1",
        maxDevices: 3,
      },
    });
    const bobId = String((bobRes.json["account"] as Record<string, unknown>)["id"]);

    // Login 3 devices for bob
    const d1 = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "bob",
        password: "BobPassword!1",
        deviceFingerprint: "fp-1",
        wgPublicKey: "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=",
      },
    });
    const d2 = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "bob",
        password: "BobPassword!1",
        deviceFingerprint: "fp-2",
        wgPublicKey: "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE=",
      },
    });
    const d3 = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "bob",
        password: "BobPassword!1",
        deviceFingerprint: "fp-3",
        wgPublicKey: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF=",
      },
    });
    const d1Token = String(d1.json["accessToken"]);
    const d2Id = String((d2.json["device"] as Record<string, unknown>)["id"]);
    const d3Token = String(d3.json["accessToken"]);

    // Client self-revokes device 2
    const selfRevoke = await h.req("DELETE", `/api/v1/client/devices/${d2Id}`, {
      token: d1Token,
    });
    expect(selfRevoke.status).toBe(200);
    expect(agentCallsCount(h.agentCalls, "DELETE")).toBe(1);

    // Client logout on device 1
    const logout1 = await h.req("POST", "/api/v1/auth/logout", {
      token: d1Token,
    });
    expect(logout1.status).toBe(200);
    expect(agentCallsCount(h.agentCalls, "DELETE")).toBe(2);

    // Disabling bob revokes remaining device 3 and blocks its token
    const disableBob = await h.req("PATCH", `/api/v1/admin/accounts/${bobId}`, {
      token: adminToken,
      body: { status: "disabled" },
    });
    expect(disableBob.status).toBe(200);
    expect(agentCallsCount(h.agentCalls, "DELETE")).toBe(3);

    const blockedSync = await h.req("GET", "/api/v1/client/sync", {
      token: d3Token,
    });
    expect(blockedSync.status).toBe(403);
    expect((blockedSync.json["error"] as Record<string, unknown>)["code"]).toBe(
      "account_disabled"
    );
  });

  it("strictly isolates admins and VPN users across login and API routes", async () => {
    const h = makeHarness();

    // Bootstrap primary admin with 6-char password (verifies >= 6 password length rule)
    const initRes = await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: { username: "rootadmin", email: "root@example.com", password: "123456" },
    });
    expect(initRes.status).toBe(201);

    const adminLogin = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "rootadmin", password: "123456", clientType: "web-admin" },
    });
    expect(adminLogin.status).toBe(200);
    const adminToken = String(adminLogin.json["accessToken"]);

    // Admin attempting to log into macOS VPN client receives 403 admin_account_not_for_vpn
    const adminClientLogin = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "rootadmin",
        password: "123456",
        clientType: "macos",
        deviceFingerprint: "fp-admin-attempt",
      },
    });
    expect(adminClientLogin.status).toBe(403);
    const adminClientErr = adminClientLogin.json["error"] as Record<string, unknown>;
    expect(adminClientErr["code"]).toBe("admin_account_not_for_vpn");
    expect(adminClientErr["message"]).toBe(
      "这是管理后台管理员账号，不能直接登录 VPN 客户端；请在管理后台「VPN 用户」中创建成员账号并分配节点。"
    );

    // Same check by email and omitted clientType (defaults to macos)
    const adminClientByEmail = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "root@example.com",
        password: "wrong-or-any-password",
        deviceFingerprint: "fp-admin-email",
      },
    });
    expect(adminClientByEmail.status).toBe(403);
    expect((adminClientByEmail.json["error"] as Record<string, unknown>)["code"]).toBe(
      "admin_account_not_for_vpn"
    );

    // Create pure VPN user with 6-char password; reject 5-char password
    const tooShort = await h.req("POST", "/api/v1/admin/accounts", {
      token: adminToken,
      body: { username: "shortpw", email: "short@example.com", password: "12345" },
    });
    expect(tooShort.status).toBe(400);

    const vpnUserRes = await h.req("POST", "/api/v1/admin/accounts", {
      token: adminToken,
      body: {
        username: "member1",
        email: "member1@example.com",
        password: "abc123",
        isAdmin: true, // ignored; users table is strictly pure VPN users
      },
    });
    expect(vpnUserRes.status).toBe(201);
    const memberAccount = vpnUserRes.json["account"] as Record<string, unknown>;
    expect(memberAccount["isAdmin"]).toBe(false);
    expect(memberAccount["accountType"]).toBe("user");

    // VPN user CANNOT log into web-admin
    const vpnToAdmin = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "member1", password: "abc123", clientType: "web-admin" },
    });
    expect(vpnToAdmin.status).toBe(401);
    expect((vpnToAdmin.json["error"] as Record<string, unknown>)["code"]).toBe(
      "invalid_credentials"
    );

    // VPN user CAN log into macOS client
    const vpnLogin = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "member1",
        password: "abc123",
        clientType: "macos",
        deviceFingerprint: "fp-member-1",
      },
    });
    expect(vpnLogin.status).toBe(200);
    const macToken = String(vpnLogin.json["accessToken"]);

    // Cross-token rejection: web-admin token rejected on /api/v1/client/*
    const adminSync = await h.req("GET", "/api/v1/client/sync", { token: adminToken });
    expect(adminSync.status).toBe(403);
    expect((adminSync.json["error"] as Record<string, unknown>)["code"]).toBe("forbidden");

    // Cross-token rejection: macos token rejected on /api/v1/admin/*
    const clientAdmins = await h.req("GET", "/api/v1/admin/admins", { token: macToken });
    expect(clientAdmins.status).toBe(403);
    expect((clientAdmins.json["error"] as Record<string, unknown>)["code"]).toBe("forbidden");

    // Admin logout succeeds and writes actor_type = 'admin' audit log
    const adminLogout = await h.req("POST", "/api/v1/auth/logout", { token: adminToken });
    expect(adminLogout.status).toBe(200);
    const adminLogoutLog = h.db.state.auditLogs.find((l) => l.action === "auth.admin_logout");
    expect(adminLogoutLog?.actor_type).toBe("admin");
    const clientLoginLog = h.db.state.auditLogs.find((l) => l.action === "auth.login");
    expect(clientLoginLog?.actor_type).toBe("user");
  });

  it("supports /api/v1/admin/admins CRUD and prevents self-disable, self-delete, and removing last active admin", async () => {
    const h = makeHarness();

    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: { username: "primary", email: "primary@example.com", password: "PrimaryPass!1" },
    });
    const login1 = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "primary", password: "PrimaryPass!1", clientType: "web-admin" },
    });
    const token1 = String(login1.json["accessToken"]);
    const primaryId = String((login1.json["user"] as Record<string, unknown>)["id"]);

    // Cannot self-disable or self-delete
    const selfDisable = await h.req("PATCH", `/api/v1/admin/admins/${primaryId}`, {
      token: token1,
      body: { status: "disabled" },
    });
    expect(selfDisable.status).toBe(400);

    const selfDelete = await h.req("DELETE", `/api/v1/admin/admins/${primaryId}`, {
      token: token1,
    });
    expect(selfDelete.status).toBe(400);

    // Create second admin with auto-generated 14-char password
    const create2 = await h.req("POST", "/api/v1/admin/admins", {
      token: token1,
      body: { username: "ops", email: "ops@example.com", role: "运维" },
    });
    expect(create2.status).toBe(201);
    const opsPw = String(create2.json["generatedPassword"]);
    expect(opsPw.length).toBe(14);
    const opsAdmin = create2.json["admin"] as Record<string, unknown>;
    const opsId = String(opsAdmin["id"]);
    expect(opsAdmin["password_hash"]).toBeUndefined();
    expect(opsAdmin["role"]).toBe("运维");
    expect(opsAdmin["status"]).toBe("active");

    // Duplicate email rejected with 409
    const dup = await h.req("POST", "/api/v1/admin/admins", {
      token: token1,
      body: { username: "ops2", email: "ops@example.com", password: "abcdef" },
    });
    expect(dup.status).toBe(409);

    // List admins returns both without password_hash
    const listRes = await h.req("GET", "/api/v1/admin/admins", { token: token1 });
    expect(listRes.status).toBe(200);
    const adminsList = listRes.json["admins"] as Array<Record<string, unknown>>;
    expect(adminsList).toHaveLength(2);
    for (const a of adminsList) {
      expect(a["password_hash"]).toBeUndefined();
    }

    // Second admin logs in with generated password
    const login2 = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "ops", password: opsPw, clientType: "web-admin" },
    });
    expect(login2.status).toBe(200);
    const token2 = String(login2.json["accessToken"]);

    // Update second admin: reset to 6-char password and disable
    const disableOps = await h.req("PATCH", `/api/v1/admin/admins/${opsId}`, {
      token: token1,
      body: { role: "值班运维", status: "disabled", password: "new666" },
    });
    expect(disableOps.status).toBe(200);
    expect((disableOps.json["admin"] as Record<string, unknown>)["status"]).toBe("disabled");

    // Disabled/password-reset admin's active PG session is immediately revoked on admin routes
    const opsBlocked = await h.req("GET", "/api/v1/admin/admins", { token: token2 });
    expect(opsBlocked.status).toBe(401);
    expect((opsBlocked.json["error"] as Record<string, unknown>)["code"]).toBe("unauthorized");

    // Disabled admin cannot log in
    const opsLoginDisabled = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "ops", password: "new666", clientType: "web-admin" },
    });
    expect(opsLoginDisabled.status).toBe(403);

    // Re-enable ops and verify login with new 6-char password
    const reEnableOps = await h.req("PATCH", `/api/v1/admin/admins/${opsId}`, {
      token: token1,
      body: { status: "active" },
    });
    expect(reEnableOps.status).toBe(200);

    const opsRelogin = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "ops", password: "new666", clientType: "web-admin" },
    });
    expect(opsRelogin.status).toBe(200);

    // Delete second admin succeeds when primary remains active
    const delOps = await h.req("DELETE", `/api/v1/admin/admins/${opsId}`, {
      token: token1,
    });
    expect(delOps.status).toBe(200);

    // Verify last-active-admin guard when only 1 active admin exists (even if triggered by another token scenario)
    const remainingList = await h.req("GET", "/api/v1/admin/admins", { token: token1 });
    expect((remainingList.json["admins"] as unknown[]).length).toBe(1);

    // Simulate a second active-check edge case: if primary is the sole active admin, disabling primary is rejected
    const guardDisable = await h.req("PATCH", `/api/v1/admin/admins/${primaryId}`, {
      token: token1,
      body: { status: "disabled" },
    });
    expect(guardDisable.status).toBe(400);

    // Audit trail contains admin CRUD actions with actorType = admin
    const audit = await h.req("GET", "/api/v1/admin/audit?limit=30", { token: token1 });
    const logs = audit.json["logs"] as Array<Record<string, unknown>>;
    const actions = logs.map((l) => l["action"]);
    expect(actions).toContain("admin.admin_created");
    expect(actions).toContain("admin.admin_updated");
    expect(actions).toContain("admin.admin_deleted");
  });

  it("increments sync_version for assigned users on node status/field changes and reflects maintenance/offline in client sync", async () => {
    const h = makeHarness();

    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: { username: "admin", email: "admin@example.com", password: "AdminPassword!1" },
    });
    const adminLogin = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "admin", password: "AdminPassword!1", clientType: "web-admin" },
    });
    const adminToken = String(adminLogin.json["accessToken"]);

    // Create 2 nodes with custom protocols
    await h.req("POST", "/api/v1/admin/nodes", {
      token: adminToken,
      body: {
        id: "jp-01",
        name: "Japan 01",
        regionCode: "JP",
        exitIP: "172.237.6.124",
        protocols: ["Hy2 v6", "WireGuard"],
        wireGuardConfig: SAMPLE_WG,
        sortOrder: 1,
      },
    });
    await h.req("POST", "/api/v1/admin/nodes", {
      token: adminToken,
      body: {
        id: "sg-01",
        name: "Singapore 01",
        regionCode: "SG",
        extraProxiesYAML: SAMPLE_EXTRA_YAML,
        sortOrder: 2,
      },
    });

    // User A is assigned jp-01 + sg-01; User B is assigned only sg-01
    const userARes = await h.req("POST", "/api/v1/admin/accounts", {
      token: adminToken,
      body: {
        username: "userA",
        email: "a@example.com",
        password: "userA123",
        nodeIds: ["jp-01", "sg-01"],
      },
    });
    const userBRes = await h.req("POST", "/api/v1/admin/accounts", {
      token: adminToken,
      body: {
        username: "userB",
        email: "b@example.com",
        password: "userB123",
        nodeIds: ["sg-01"],
      },
    });
    expect(userARes.status).toBe(201);
    expect(userBRes.status).toBe(201);

    const loginA = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "userA", password: "userA123", deviceFingerprint: "fp-a" },
    });
    const loginB = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "userB", password: "userB123", deviceFingerprint: "fp-b" },
    });
    const tokenA = String(loginA.json["accessToken"]);
    const tokenB = String(loginB.json["accessToken"]);

    // Initial sync: A has v1 with 2 online nodes, B has v1 with 1 online node
    const syncA1 = await h.req("GET", "/api/v1/client/sync", { token: tokenA });
    const syncB1 = await h.req("GET", "/api/v1/client/sync", { token: tokenB });
    expect(syncA1.json["syncVersion"]).toBe(1);
    expect(syncB1.json["syncVersion"]).toBe(1);
    expect((syncA1.json["nodes"] as unknown[]).length).toBe(2);

    // 1. Switch jp-01 to maintenance -> bumps userA to v2, leaves userB at v1, keeps custom protocols
    const patchMaint = await h.req("PATCH", "/api/v1/admin/nodes/jp-01", {
      token: adminToken,
      body: { status: "maintenance" },
    });
    expect(patchMaint.status).toBe(200);
    expect(patchMaint.json["affectedUsers"]).toBe(1);
    expect((patchMaint.json["node"] as Record<string, unknown>)["protocols"]).toEqual([
      "Hy2 v6",
      "WireGuard",
    ]);

    const syncA2 = await h.req("GET", "/api/v1/client/sync", { token: tokenA });
    const syncB2 = await h.req("GET", "/api/v1/client/sync", { token: tokenB });
    expect(syncA2.json["syncVersion"]).toBe(2);
    expect(syncB2.json["syncVersion"]).toBe(1);
    const nodesA2 = syncA2.json["nodes"] as Array<Record<string, unknown>>;
    expect(nodesA2).toHaveLength(2);
    const jpMaint = nodesA2.find((n) => n["id"] === "jp-01");
    expect(jpMaint?.["status"]).toBe("maintenance");

    // 2. Switch jp-01 to offline -> bumps userA to v3, removes jp-01 from client sync
    const patchOffline = await h.req("PATCH", "/api/v1/admin/nodes/jp-01", {
      token: adminToken,
      body: { status: "offline" },
    });
    expect(patchOffline.status).toBe(200);
    expect(patchOffline.json["affectedUsers"]).toBe(1);

    const syncA3 = await h.req("GET", "/api/v1/client/sync", { token: tokenA });
    expect(syncA3.json["syncVersion"]).toBe(3);
    const nodesA3 = syncA3.json["nodes"] as Array<Record<string, unknown>>;
    expect(nodesA3).toHaveLength(1);
    expect(nodesA3[0]!["id"]).toBe("sg-01");

    // 3. Updating node name/exitIP on sg-01 bumps BOTH userA (v4) and userB (v2)
    const patchSg = await h.req("PATCH", "/api/v1/admin/nodes/sg-01", {
      token: adminToken,
      body: { name: "Singapore Express", exitIP: "203.0.113.99", sortOrder: 5 },
    });
    expect(patchSg.status).toBe(200);
    expect(patchSg.json["affectedUsers"]).toBe(2);

    const syncA4 = await h.req("GET", "/api/v1/client/sync", { token: tokenA });
    const syncB4 = await h.req("GET", "/api/v1/client/sync", { token: tokenB });
    expect(syncA4.json["syncVersion"]).toBe(4);
    expect(syncB4.json["syncVersion"]).toBe(2);
    expect((syncB4.json["nodes"] as Array<Record<string, unknown>>)[0]!["name"]).toBe(
      "Singapore Express"
    );

    // 4. Bootstrap stats reflect 1 online, 0 maintenance, 1 offline
    const boot = await h.req("GET", "/api/v1/admin/bootstrap", { token: adminToken });
    const stats = boot.json["stats"] as Record<string, unknown>;
    expect(stats["onlineNodes"]).toBe(1);
    expect(stats["maintenanceNodes"]).toBe(0);
    expect(stats["offlineNodes"]).toBe(1);
  });

  it("sets HttpOnly session cookie on web-admin login, accepts cookie auth across reloads, and clears it on logout", async () => {
    const h = makeHarness();
    const initRes = await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: {
        username: "winjay",
        email: "winjay@ygvpn.example",
        password: "AdminPassword!23",
      },
    });
    expect(initRes.status).toBe(201);

    const loginRes = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "winjay",
        password: "AdminPassword!23",
        clientType: "web-admin",
      },
    });
    expect(loginRes.status).toBe(200);
    const setCookie = loginRes.headers.get("Set-Cookie") || "";
    expect(setCookie).toContain("yg_vpn_admin_session=");
    expect(setCookie).toContain("HttpOnly");
    expect(setCookie).toContain("Secure");
    const cookiePair = setCookie.split(";")[0]!;

    // Simulated reload: no Authorization header, only HttpOnly cookie
    const probeUnauth = await h.req("GET", "/api/v1/admin/bootstrap?probe=1");
    expect(probeUnauth.status).toBe(200);
    expect(probeUnauth.json["authenticated"]).toBe(false);

    const bootRes = await h.req("GET", "/api/v1/admin/bootstrap?probe=1", {
      headers: { Cookie: cookiePair },
    });
    expect(bootRes.status).toBe(200);
    expect(bootRes.json["authenticated"]).toBe(true);
    expect((bootRes.json["currentUser"] as Record<string, unknown>)["username"]).toBe("winjay");

    // Logout using cookie clears cookie with Max-Age=0 and immediately revokes PG session
    const logoutRes = await h.req("POST", "/api/v1/auth/logout", {
      headers: { Cookie: cookiePair },
    });
    expect(logoutRes.status).toBe(200);
    const clearCookie = logoutRes.headers.get("Set-Cookie") || "";
    expect(clearCookie).toContain("yg_vpn_admin_session=");
    expect(clearCookie).toContain("Max-Age=0");

    // Reusing logged-out cookie or Bearer token immediately fails with 401
    const afterLogoutCookie = await h.req("GET", "/api/v1/admin/bootstrap", {
      headers: { Cookie: cookiePair },
    });
    expect(afterLogoutCookie.status).toBe(401);
    const afterLogoutBearer = await h.req("GET", "/api/v1/admin/bootstrap", {
      token: String(loginRes.json["accessToken"]),
    });
    expect(afterLogoutBearer.status).toBe(401);
  });

  it("stores opaque ygas_ admin sessions in PostgreSQL, supports sliding renewal, expiry, session revocation, and legacy JWT fallback", async () => {
    const h = makeHarness();
    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: {
        username: "root",
        email: "root@ygvpn.example",
        password: "RootPassword!1",
      },
    });

    // Seed a stale expired session (>7 days expired) to verify opportunistic cleanup on login
    const staleExpiredAt = new Date(h.now().getTime() - 8 * 24 * 60 * 60 * 1000).toISOString();
    h.db.state.adminSessions.push({
      id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      admin_id: h.db.state.admins[0]!.id,
      token_hash: "stale-hash-to-be-cleaned",
      user_agent: "OldBrowser",
      ip_address: "198.51.100.1",
      expires_at: staleExpiredAt,
      last_seen_at: staleExpiredAt,
      revoked_at: null,
      created_at: staleExpiredAt,
    });

    const longUa = `Mozilla/5.0 ${"X".repeat(300)}`;
    const login1 = await h.req("POST", "/api/v1/auth/login", {
      headers: {
        "User-Agent": longUa,
        "CF-Connecting-IP": "203.0.113.42",
      },
      body: {
        identifier: "root",
        password: "RootPassword!1",
        clientType: "web-admin",
      },
    });
    expect(login1.status).toBe(200);
    const token1 = String(login1.json["accessToken"]);
    const sessionId1 = String(login1.json["sessionId"]);
    expect(token1.startsWith("ygas_")).toBe(true);
    expect(login1.json["expiresIn"]).toBe(604800);
    const setCookie1 = login1.headers.get("Set-Cookie") ?? "";
    expect(setCookie1).toContain(`yg_vpn_admin_session=${token1}`);
    expect(setCookie1).toContain("HttpOnly");
    expect(setCookie1).toContain("SameSite=Lax");
    expect(setCookie1).toContain("Max-Age=604800");
    expect(setCookie1).toContain("Secure");
    const cookie1 = setCookie1.split(";")[0]!;

    // Stale >7d session cleaned, only fresh session remains with truncated UA and IP
    expect(h.db.state.adminSessions).toHaveLength(1);
    const stored1 = h.db.state.adminSessions[0]!;
    expect(stored1.id).toBe(sessionId1);
    expect(stored1.token_hash).toBe(hashSessionToken(token1));
    expect(stored1.user_agent.length).toBe(256);
    expect(stored1.ip_address).toBe("203.0.113.42");

    // Second login from another browser via X-Forwarded-For
    const login2 = await h.req("POST", "/api/v1/auth/login", {
      headers: {
        "User-Agent": "Safari/18.0",
        "X-Forwarded-For": "198.51.100.77, 10.0.0.1",
      },
      body: {
        identifier: "root",
        password: "RootPassword!1",
        clientType: "web-admin",
      },
    });
    expect(login2.status).toBe(200);
    const sessionId2 = String(login2.json["sessionId"]);
    const cookie2 = (login2.headers.get("Set-Cookie") ?? "").split(";")[0]!;

    // List active sessions from session 1: both visible, only session 1 has isCurrent=true
    const sessList = await h.req("GET", "/api/v1/admin/sessions", {
      headers: { Cookie: cookie1 },
    });
    expect(sessList.status).toBe(200);
    const sessions = sessList.json["sessions"] as Array<Record<string, unknown>>;
    expect(sessions).toHaveLength(2);
    const s1View = sessions.find((s) => s["id"] === sessionId1)!;
    const s2View = sessions.find((s) => s["id"] === sessionId2)!;
    expect(s1View["isCurrent"]).toBe(true);
    expect(s1View["adminUsername"]).toBe("root");
    expect(s1View["adminEmail"]).toBe("root@ygvpn.example");
    expect(s2View["isCurrent"]).toBe(false);
    expect(s2View["ipAddress"]).toBe("198.51.100.77");

    // Kick session 2 from session 1 -> session 2's cookie immediately fails with 401
    const kickRes = await h.req("DELETE", `/api/v1/admin/sessions/${sessionId2}`, {
      headers: { Cookie: cookie1 },
    });
    expect(kickRes.status).toBe(200);
    expect(
      h.db.state.auditLogs.some(
        (l) => l.action === "admin.session_revoked" && l.target_id === sessionId2
      )
    ).toBe(true);

    const kickedAccess = await h.req("GET", "/api/v1/admin/bootstrap", {
      headers: { Cookie: cookie2 },
    });
    expect(kickedAccess.status).toBe(401);
    expect((kickedAccess.json["error"] as Record<string, unknown>)["code"]).toBe(
      "unauthorized"
    );

    // Advance 6 minutes -> updates last_seen_at without sliding expires_at (still >6 days left)
    const expBeforeSlide = stored1.expires_at;
    h.advanceMs(6 * 60 * 1000);
    const after6m = await h.req("GET", "/api/v1/admin/admins", {
      headers: { Cookie: cookie1 },
    });
    expect(after6m.status).toBe(200);
    expect(h.db.state.adminSessions[0]!.last_seen_at).toBe(h.now().toISOString());
    expect(h.db.state.adminSessions[0]!.expires_at).toBe(expBeforeSlide);

    // Advance 2 days (remaining < 6 days) -> slides expires_at forward by 7 days
    h.advanceMs(2 * 24 * 60 * 60 * 1000);
    const after2d = await h.req("GET", "/api/v1/admin/admins", {
      headers: { Cookie: cookie1 },
    });
    expect(after2d.status).toBe(200);
    expect(h.db.state.adminSessions[0]!.expires_at).toBe(
      new Date(h.now().getTime() + 7 * 24 * 60 * 60 * 1000).toISOString()
    );

    // Advance 7 days + 1s -> session expires with 401 token_expired
    h.advanceMs(7 * 24 * 60 * 60 * 1000 + 1000);
    const expiredRes = await h.req("GET", "/api/v1/admin/admins", {
      headers: { Cookie: cookie1 },
    });
    expect(expiredRes.status).toBe(401);
    expect((expiredRes.json["error"] as Record<string, unknown>)["code"]).toBe(
      "token_expired"
    );

    // Legacy HS256 JWT compatibility path still authenticates active web-admin and rejects disabled admin with 403
    const tm = new TokenManager(h.env.YG_TOKEN_SECRET!, h.now);
    const legacyJwt = tm.signAccessToken(
      {
        sub: h.db.state.admins[0]!.id,
        usr: "root",
        adm: true,
        typ: "web-admin",
      },
      3600
    ).token;
    const legacyOk = await h.req("GET", "/api/v1/admin/admins", { token: legacyJwt });
    expect(legacyOk.status).toBe(200);

    // Password-only reset revokes target admin's active sessions immediately
    const opsCreate = await h.req("POST", "/api/v1/admin/admins", {
      token: legacyJwt,
      body: { username: "ops2", email: "ops2@ygvpn.example", password: "OldPassword!1" },
    });
    const ops2Id = String((opsCreate.json["admin"] as Record<string, unknown>)["id"]);
    const ops2Login = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "ops2", password: "OldPassword!1", clientType: "web-admin" },
    });
    const ops2Cookie = (ops2Login.headers.get("Set-Cookie") ?? "").split(";")[0]!;
    expect(
      (await h.req("GET", "/api/v1/admin/admins", { headers: { Cookie: ops2Cookie } })).status
    ).toBe(200);

    const resetPw = await h.req("PATCH", `/api/v1/admin/admins/${ops2Id}`, {
      token: legacyJwt,
      body: { password: "NewPassword!2" },
    });
    expect(resetPw.status).toBe(200);
    const afterReset = await h.req("GET", "/api/v1/admin/admins", {
      headers: { Cookie: ops2Cookie },
    });
    expect(afterReset.status).toBe(401);

    // Relogin ops2, then delete ops2 -> sessions revoked/cascaded immediately
    const ops2Relogin = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "ops2", password: "NewPassword!2", clientType: "web-admin" },
    });
    const ops2Cookie2 = (ops2Relogin.headers.get("Set-Cookie") ?? "").split(";")[0]!;
    const delOps2 = await h.req("DELETE", `/api/v1/admin/admins/${ops2Id}`, {
      token: legacyJwt,
    });
    expect(delOps2.status).toBe(200);
    const afterDelete = await h.req("GET", "/api/v1/admin/admins", {
      headers: { Cookie: ops2Cookie2 },
    });
    expect(afterDelete.status).toBe(401);
  });

  it("caches bootstrap, client_sync, and node_probe in PostgreSQL app_cache with invalidation, refresh bypass, stats, purge, and graceful degradation", async () => {
    const h = makeHarness();
    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: { username: "admin1", email: "admin1@ygvpn.example", password: "AdminPassword!1" },
    });
    const login1 = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "admin1", password: "AdminPassword!1", clientType: "web-admin" },
    });
    const cookie1 = (login1.headers.get("Set-Cookie") ?? "").split(";")[0]!;

    // Create second admin to verify cached bootstrap still returns live currentUser per admin
    await h.req("POST", "/api/v1/admin/admins", {
      headers: { Cookie: cookie1 },
      body: { username: "admin2", email: "admin2@ygvpn.example", password: "AdminPassword!2" },
    });
    const login2 = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "admin2", password: "AdminPassword!2", clientType: "web-admin" },
    });
    const cookie2 = (login2.headers.get("Set-Cookie") ?? "").split(";")[0]!;

    // 1. First bootstrap via cookie -> MISS; second -> HIT (skips nodes/users table queries)
    const boot1 = await h.req("GET", "/api/v1/admin/bootstrap", {
      headers: { Cookie: cookie1 },
    });
    expect(boot1.status).toBe(200);
    expect(boot1.headers.get("X-YG-Cache")).toBe("MISS");
    expect((boot1.json["currentUser"] as Record<string, unknown>)["username"]).toBe("admin1");

    const queriesBeforeHit = h.db.queryLog.length;
    const boot2 = await h.req("GET", "/api/v1/admin/bootstrap", {
      headers: { Cookie: cookie2 },
    });
    expect(boot2.status).toBe(200);
    expect(boot2.headers.get("X-YG-Cache")).toBe("HIT");
    // Live currentUser merged from authenticated admin2
    expect((boot2.json["currentUser"] as Record<string, unknown>)["username"]).toBe("admin2");
    const hitQueries = h.db.queryLog.slice(queriesBeforeHit);
    expect(hitQueries.some((q) => q.includes("FROM nodes n"))).toBe(false);
    expect(hitQueries.some((q) => q.includes("FROM users ORDER BY"))).toBe(false);

    // 2. ?refresh=1 and ?nocache=1 force MISS
    const refreshRes = await h.req("GET", "/api/v1/admin/bootstrap?refresh=1", {
      headers: { Cookie: cookie1 },
    });
    expect(refreshRes.status).toBe(200);
    expect(refreshRes.headers.get("X-YG-Cache")).toBe("MISS");

    const nocacheRes = await h.req("GET", "/api/v1/admin/bootstrap?nocache=1", {
      headers: { Cookie: cookie1 },
    });
    expect(nocacheRes.status).toBe(200);
    expect(nocacheRes.headers.get("X-YG-Cache")).toBe("MISS");

    // 3. Write operation (create node) invalidates bootstrap and populates node_probe
    const nodeCreate = await h.req("POST", "/api/v1/admin/nodes", {
      headers: { Cookie: cookie1 },
      body: {
        id: "jp-cache-01",
        name: "Japan Cache 01",
        regionCode: "JP",
        exitIP: "172.237.6.124",
        latencyMs: 88,
        wireGuardConfig: SAMPLE_WG,
      },
    });
    expect(nodeCreate.status).toBe(201);
    const probeEntry = h.db.state.appCache.find(
      (e) => e.cache_key === "node:probe:jp-cache-01"
    );
    expect(probeEntry).toBeDefined();
    expect(probeEntry?.namespace).toBe("node_probe");
    expect((probeEntry?.payload as Record<string, unknown>)["latencyMs"]).toBe(88);

    const bootAfterWrite = await h.req("GET", "/api/v1/admin/bootstrap", {
      headers: { Cookie: cookie1 },
    });
    expect(bootAfterWrite.headers.get("X-YG-Cache")).toBe("MISS");
    expect((bootAfterWrite.json["nodes"] as unknown[]).length).toBe(1);

    // 4. Client sync cache: MISS -> HIT (skips user_nodes JOIN nodes), invalidated on node update
    const accRes = await h.req("POST", "/api/v1/admin/accounts", {
      headers: { Cookie: cookie1 },
      body: {
        username: "syncuser",
        email: "sync@ygvpn.example",
        password: "SyncUser!1",
        nodeIds: ["jp-cache-01"],
      },
    });
    expect(accRes.status).toBe(201);

    const macLogin = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "syncuser",
        password: "SyncUser!1",
        clientType: "macos",
        deviceFingerprint: "fp-cache-mac",
      },
    });
    expect(macLogin.status).toBe(200);
    const macToken = String(macLogin.json["accessToken"]);

    const sync1 = await h.req("GET", "/api/v1/client/sync", { token: macToken });
    expect(sync1.status).toBe(200);
    expect(sync1.headers.get("X-YG-Cache")).toBe("MISS");
    expect((sync1.json["nodes"] as unknown[]).length).toBe(1);

    const queriesBeforeSyncHit = h.db.queryLog.length;
    const sync2 = await h.req("GET", "/api/v1/client/sync", { token: macToken });
    expect(sync2.status).toBe(200);
    expect(sync2.headers.get("X-YG-Cache")).toBe("HIT");
    expect((sync2.json["nodes"] as unknown[]).length).toBe(1);
    const syncHitQueries = h.db.queryLog.slice(queriesBeforeSyncHit);
    expect(
      syncHitQueries.some((q) =>
        q.includes("FROM user_nodes un JOIN nodes n ON n.id = un.node_id")
      )
    ).toBe(false);

    // Update node latency/status -> updates node_probe & invalidates client_sync + bootstrap
    const patchNode = await h.req("PATCH", "/api/v1/admin/nodes/jp-cache-01", {
      headers: { Cookie: cookie1 },
      body: { latencyMs: 112, status: "maintenance" },
    });
    expect(patchNode.status).toBe(200);
    const updatedProbe = h.db.state.appCache.find(
      (e) => e.cache_key === "node:probe:jp-cache-01"
    );
    expect((updatedProbe?.payload as Record<string, unknown>)["latencyMs"]).toBe(112);
    expect((updatedProbe?.payload as Record<string, unknown>)["status"]).toBe("maintenance");

    const sync3 = await h.req("GET", "/api/v1/client/sync", { token: macToken });
    expect(sync3.status).toBe(200);
    expect(sync3.headers.get("X-YG-Cache")).toBe("MISS");
    expect(
      ((sync3.json["nodes"] as Array<Record<string, unknown>>)[0] ?? {})["status"]
    ).toBe("maintenance");

    // 5. Populate bootstrap cache + seed an expired cache entry -> inspect /api/v1/admin/cache/stats
    await h.req("GET", "/api/v1/admin/bootstrap", { headers: { Cookie: cookie1 } });
    h.db.state.appCache.push({
      cache_key: "stale:expired:key",
      namespace: "bootstrap",
      payload: {},
      expires_at: new Date(h.now().getTime() - 10_000).toISOString(),
      updated_at: h.now().toISOString(),
    });

    const statsRes = await h.req("GET", "/api/v1/admin/cache/stats", {
      headers: { Cookie: cookie1 },
    });
    expect(statsRes.status).toBe(200);
    expect(statsRes.json["activeAdminSessions"]).toBe(2);
    expect(statsRes.json["totalEntries"]).toBe(5);
    expect(statsRes.json["activeEntries"]).toBe(4);
    expect(statsRes.json["expiredEntries"]).toBe(1);
    const nsStats = statsRes.json["namespaces"] as Array<Record<string, unknown>>;
    expect(nsStats.map((n) => n["namespace"])).toEqual([
      "app_release",
      "bootstrap",
      "client_sync",
      "node_probe",
    ]);

    // 6. DELETE /api/v1/admin/cache?namespace=client_sync removes only client_sync
    const purgeOne = await h.req("DELETE", "/api/v1/admin/cache?namespace=client_sync", {
      headers: { Cookie: cookie1 },
    });
    expect(purgeOne.status).toBe(200);
    expect(purgeOne.json["deleted"]).toBe(1);
    expect(purgeOne.json["namespace"]).toBe("client_sync");
    expect(
      h.db.state.appCache.some((e) => e.namespace === "client_sync")
    ).toBe(false);
    expect(
      h.db.state.appCache.some((e) => e.namespace === "node_probe")
    ).toBe(true);

    // 7. DELETE /api/v1/admin/cache clears remaining cache and writes audit logs
    const purgeAll = await h.req("DELETE", "/api/v1/admin/cache", {
      headers: { Cookie: cookie1 },
    });
    expect(purgeAll.status).toBe(200);
    expect(Number(purgeAll.json["deleted"])).toBeGreaterThanOrEqual(2);
    expect(h.db.state.appCache).toHaveLength(0);
    expect(
      h.db.state.auditLogs.filter((l) => l.action === "admin.cache_cleared").length
    ).toBe(2);

    // 8. macOS client logout invalidates bootstrap cache
    await h.req("GET", "/api/v1/admin/bootstrap", { headers: { Cookie: cookie1 } });
    expect(
      h.db.state.appCache.some((e) => e.namespace === "bootstrap")
    ).toBe(true);
    const macLogout = await h.req("POST", "/api/v1/auth/logout", {
      token: macToken,
    });
    expect(macLogout.status).toBe(200);
    expect(
      h.db.state.appCache.some((e) => e.namespace === "bootstrap")
    ).toBe(false);

    // 9. Deleting node removes its node_probe key
    await h.req("PATCH", "/api/v1/admin/nodes/jp-cache-01", {
      headers: { Cookie: cookie1 },
      body: { latencyMs: 90 },
    });
    expect(
      h.db.state.appCache.some((e) => e.cache_key === "node:probe:jp-cache-01")
    ).toBe(true);
    const delNode = await h.req("DELETE", "/api/v1/admin/nodes/jp-cache-01", {
      headers: { Cookie: cookie1 },
    });
    expect(delNode.status).toBe(200);
    expect(
      h.db.state.appCache.some((e) => e.cache_key === "node:probe:jp-cache-01")
    ).toBe(false);

    // 10. Graceful degradation: simulated app_cache outage does not block bootstrap
    h.db.failAppCache = true;
    const degradedBoot = await h.req("GET", "/api/v1/admin/bootstrap", {
      headers: { Cookie: cookie1 },
    });
    expect(degradedBoot.status).toBe(200);
    expect(degradedBoot.headers.get("X-YG-Cache")).toBe("MISS");
    h.db.failAppCache = false;

    // 11. 405 Method Not Allowed guards for new endpoints
    expect((await h.req("POST", "/api/v1/admin/sessions", { headers: { Cookie: cookie1 } })).status).toBe(405);
    expect((await h.req("POST", "/api/v1/admin/cache/stats", { headers: { Cookie: cookie1 } })).status).toBe(405);
    expect((await h.req("GET", "/api/v1/admin/cache", { headers: { Cookie: cookie1 } })).status).toBe(405);
  });

  it("returns full node config on includeConfig=1 and generates Ubuntu deploy script", async () => {
    const h = makeHarness();
    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: {
        username: "admin",
        email: "admin@ygvpn.example",
        password: "AdminPassword!1",
      },
    });
    const login = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "admin", password: "AdminPassword!1", clientType: "web-admin" },
    });
    const cookie = (login.headers.get("Set-Cookie") ?? "").split(";")[0]!;

    const createRes = await h.req("POST", "/api/v1/admin/nodes", {
      headers: { Cookie: cookie },
      body: {
        id: "sg-deploy-01",
        name: "新加坡 1",
        regionCode: "SG",
        serverLabel: "新加坡",
        exitIP: "198.51.100.88",
        wireGuardConfig: SAMPLE_WG,
      },
    });
    expect(createRes.status).toBe(201);

    // Default GET hides raw config; includeConfig=1 exposes stored WG config to admin
    const summaryRes = await h.req("GET", "/api/v1/admin/nodes/sg-deploy-01", {
      headers: { Cookie: cookie },
    });
    expect(summaryRes.status).toBe(200);
    expect((summaryRes.json["node"] as Record<string, unknown>)["wireGuardConfig"]).toBeUndefined();

    const detailRes = await h.req("GET", "/api/v1/admin/nodes/sg-deploy-01?includeConfig=1", {
      headers: { Cookie: cookie },
    });
    expect(detailRes.status).toBe(200);
    expect(String((detailRes.json["node"] as Record<string, unknown>)["wireGuardConfig"])).toContain("[Interface]");

    // Deploy script JSON + shell download
    const deployRes = await h.req(
      "GET",
      "/api/v1/admin/nodes/sg-deploy-01/deploy-script?port=51821&subnetPrefix=10.66.69",
      { headers: { Cookie: cookie } }
    );
    expect(deployRes.status).toBe(200);
    expect(deployRes.json["filename"]).toBe("yg-vpn-deploy-sg-deploy-01.sh");
    expect(String(deployRes.json["script"])).toContain("WG_PORT='51821'");
    expect(String(deployRes.json["script"])).toContain("WG_PREFIX='10.66.69'");
    expect(String(deployRes.json["script"])).toContain("systemctl enable --now \"wg-quick@${WG_IFACE}\"");
  });

  it("issues one-time 10m enroll token, embeds auto-register in script, registers node once, and blocks replay/expiry", async () => {
    const h = makeHarness();
    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: {
        username: "admin",
        email: "admin@ygvpn.example",
        password: "AdminPassword!1",
      },
    });
    const login = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "admin", password: "AdminPassword!1", clientType: "web-admin" },
    });
    const cookie = (login.headers.get("Set-Cookie") ?? "").split(";")[0]!;

    const enrollRes = await h.req("POST", "/api/v1/admin/nodes/enroll-token", {
      headers: { Cookie: cookie },
      body: {
        id: "sg-auto-01",
        name: "新加坡 1",
        regionCode: "SG",
        serverLabel: "新加坡",
        port: 51822,
        subnetPrefix: "10.66.70",
      },
    });
    expect(enrollRes.status).toBe(201);
    const token = String(enrollRes.json["token"]);
    expect(token.startsWith("ygen_")).toBe(true);
    expect(enrollRes.json["expiresIn"]).toBe(600);
    expect(String(enrollRes.json["script"])).toContain("/api/v1/nodes/register");
    expect(String(enrollRes.json["script"])).toContain(`ENROLL_TOKEN='${token}'`);

    // Invalid WG config does not burn token
    const badReg = await h.req("POST", "/api/v1/nodes/register", {
      token,
      body: { wireGuardConfig: "not-valid-wg" },
    });
    expect(badReg.status).toBe(400);

    // Valid registration creates node in DB and consumes token
    const okReg = await h.req("POST", "/api/v1/nodes/register", {
      token,
      body: {
        exitIP: "198.51.100.55",
        endpointHost: "198.51.100.55",
        endpointPort: 51822,
        wireGuardConfig: SAMPLE_WG,
      },
    });
    expect(okReg.status).toBe(201);
    expect((okReg.json["node"] as Record<string, unknown>)["id"]).toBe("sg-auto-01");
    expect((okReg.json["node"] as Record<string, unknown>)["exitIP"]).toBe("198.51.100.55");

    // Replay fails with 401
    const replay = await h.req("POST", "/api/v1/nodes/register", {
      token,
      body: { wireGuardConfig: SAMPLE_WG },
    });
    expect(replay.status).toBe(401);

    // Expired token fails with 401
    const enroll2 = await h.req("POST", "/api/v1/admin/nodes/enroll-token", {
      headers: { Cookie: cookie },
      body: { id: "us-exp-01", name: "美国 1", regionCode: "US" },
    });
    h.advanceMs(601 * 1000);
    const expiredReg = await h.req("POST", "/api/v1/nodes/register", {
      token: String(enroll2.json["token"]),
      body: { wireGuardConfig: SAMPLE_WG },
    });
    expect(expiredReg.status).toBe(401);
  });

  it("serves deploy-template with python3, avoids Chinese-name ID collisions, blocks overwrite by default, and preserves extraProxiesYAML/relay on allowOverwrite", async () => {
    const h = makeHarness();
    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: {
        username: "admin",
        email: "admin@ygvpn.example",
        password: "AdminPassword!1",
      },
    });
    const login = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "admin", password: "AdminPassword!1", clientType: "web-admin" },
    });
    const cookie = (login.headers.get("Set-Cookie") ?? "").split(";")[0]!;

    // 1. GET /api/v1/admin/nodes/deploy-template (auth required, returns 200 & includes python3)
    const unauthTpl = await h.req("GET", "/api/v1/admin/nodes/deploy-template");
    expect(unauthTpl.status).toBe(401);

    const wrongMethodTpl = await h.req("POST", "/api/v1/admin/nodes/deploy-template", {
      headers: { Cookie: cookie },
    });
    expect(wrongMethodTpl.status).toBe(405);

    const tplRes = await h.req(
      "GET",
      "/api/v1/admin/nodes/deploy-template?id=jp-tpl-01&name=%E6%97%A5%E6%9C%AC%E6%A8%A1%E6%9D%BF&port=51828&subnetPrefix=10.66.77&endpointHost=jp.example.com",
      { headers: { Cookie: cookie } }
    );
    expect(tplRes.status).toBe(200);
    expect(tplRes.json["filename"]).toBe("yg-vpn-deploy-jp-tpl-01.sh");
    expect(tplRes.json["nodeId"]).toBe("jp-tpl-01");
    expect(tplRes.json["port"]).toBe(51828);
    expect(tplRes.json["subnetPrefix"]).toBe("10.66.77");
    expect(tplRes.json["endpointHost"]).toBe("jp.example.com");
    const tplScript = String(tplRes.json["script"]);
    expect(tplScript).toContain("apt-get install -y -qq wireguard wireguard-tools iptables iproute2 curl python3");
    expect(tplScript).toContain("WG_PORT='51828'");
    expect(tplScript).toContain("WG_PREFIX='10.66.77'");
    expect(tplScript).toContain("PREFERRED_HOST='jp.example.com'");

    // 2. Chinese name without explicit id uses region prefix and appends random suffix on collision
    const cnEnroll1 = await h.req("POST", "/api/v1/admin/nodes/enroll-token", {
      headers: { Cookie: cookie },
      body: { name: "新加坡 1", regionCode: "SG" },
    });
    expect(cnEnroll1.status).toBe(201);
    const cnNodeId1 = String(cnEnroll1.json["nodeId"]);
    expect(cnNodeId1.startsWith("sg-node")).toBe(true);
    expect(cnNodeId1).not.toBe("1");
    expect(cnNodeId1).not.toBe("node");

    const cnReg1 = await h.req("POST", "/api/v1/nodes/register", {
      token: String(cnEnroll1.json["token"]),
      body: { exitIP: "198.51.100.11", wireGuardConfig: SAMPLE_WG },
    });
    expect(cnReg1.status).toBe(201);

    const cnEnroll2 = await h.req("POST", "/api/v1/admin/nodes/enroll-token", {
      headers: { Cookie: cookie },
      body: { name: "新加坡 1", regionCode: "SG" },
    });
    expect(cnEnroll2.status).toBe(201);
    const cnNodeId2 = String(cnEnroll2.json["nodeId"]);
    expect(cnNodeId2).not.toBe(cnNodeId1);
    expect(cnNodeId2.startsWith(`${cnNodeId1}-`)).toBe(true);

    const cnReg2 = await h.req("POST", "/api/v1/nodes/register", {
      token: String(cnEnroll2.json["token"]),
      body: { exitIP: "198.51.100.12", wireGuardConfig: SAMPLE_WG },
    });
    expect(cnReg2.status).toBe(201);

    // 3. Existing node with extraProxiesYAML & relay: default enroll blocks overwrite (409 node_exists)
    const createProtected = await h.req("POST", "/api/v1/admin/nodes", {
      headers: { Cookie: cookie },
      body: {
        id: "sg-protected-01",
        name: "新加坡主力",
        regionCode: "SG",
        serverLabel: "新加坡",
        exitIP: "198.51.100.10",
        wireGuardConfig: SAMPLE_WG,
        extraProxiesYAML: SAMPLE_EXTRA_YAML,
        relay: { host: "relay.example.com", user: "ops", port: 2222 },
      },
    });
    expect(createProtected.status).toBe(201);

    const noOverwriteEnroll = await h.req("POST", "/api/v1/admin/nodes/enroll-token", {
      headers: { Cookie: cookie },
      body: { id: "sg-protected-01", name: "恶意覆盖", regionCode: "SG" },
    });
    expect(noOverwriteEnroll.status).toBe(201);
    expect(noOverwriteEnroll.json["allowOverwrite"]).toBe(false);

    const conflictReg = await h.req("POST", "/api/v1/nodes/register", {
      token: String(noOverwriteEnroll.json["token"]),
      body: { exitIP: "203.0.113.99", wireGuardConfig: SAMPLE_WG },
    });
    expect(conflictReg.status).toBe(409);
    expect((conflictReg.json["error"] as Record<string, unknown>)["code"]).toBe("node_exists");
    expect(String((conflictReg.json["error"] as Record<string, unknown>)["message"])).toContain("已存在");

    const afterConflict = await h.req(
      "GET",
      "/api/v1/admin/nodes/sg-protected-01?includeConfig=1",
      { headers: { Cookie: cookie } }
    );
    expect(afterConflict.status).toBe(200);
    const intactNode = afterConflict.json["node"] as Record<string, unknown>;
    expect(intactNode["name"]).toBe("新加坡主力");
    expect(intactNode["exitIP"]).toBe("198.51.100.10");
    expect(intactNode["extraProxiesYAML"]).toBe(SAMPLE_EXTRA_YAML);
    expect(intactNode["relay"]).toEqual({ host: "relay.example.com", user: "ops", port: 2222 });

    // 4. allowOverwrite: true updates WG/exitIP while preserving extraProxiesYAML & relay
    const overwriteEnroll = await h.req("POST", "/api/v1/admin/nodes/enroll-token", {
      headers: { Cookie: cookie },
      body: {
        id: "sg-protected-01",
        name: "新加坡主力 V2",
        regionCode: "SG",
        allowOverwrite: true,
      },
    });
    expect(overwriteEnroll.status).toBe(201);
    expect(overwriteEnroll.json["allowOverwrite"]).toBe(true);

    const overwriteReg = await h.req("POST", "/api/v1/nodes/register", {
      token: String(overwriteEnroll.json["token"]),
      body: {
        exitIP: "198.51.100.99",
        endpointHost: "198.51.100.99",
        endpointPort: 51829,
        wireGuardConfig: SAMPLE_WG,
      },
    });
    expect(overwriteReg.status).toBe(201);

    const afterOverwrite = await h.req(
      "GET",
      "/api/v1/admin/nodes/sg-protected-01?includeConfig=1",
      { headers: { Cookie: cookie } }
    );
    expect(afterOverwrite.status).toBe(200);
    const updatedNode = afterOverwrite.json["node"] as Record<string, unknown>;
    expect(updatedNode["name"]).toBe("新加坡主力 V2");
    expect(updatedNode["exitIP"]).toBe("198.51.100.99");
    expect(updatedNode["endpointPort"]).toBe(51829);
    expect(updatedNode["extraProxiesYAML"]).toBe(SAMPLE_EXTRA_YAML);
    expect(updatedNode["relay"]).toEqual({ host: "relay.example.com", user: "ops", port: 2222 });
    expect(updatedNode["protocols"]).toContain("Hysteria2");

    // 5. Admin login does not invalidate existing bootstrap cache and still writes audit log
    const bootWarm = await h.req("GET", "/api/v1/admin/bootstrap", {
      headers: { Cookie: cookie },
    });
    expect(bootWarm.status).toBe(200);
    expect(bootWarm.headers.get("X-YG-Cache")).toBe("MISS");

    const login2 = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "admin", password: "AdminPassword!1", clientType: "web-admin" },
    });
    expect(login2.status).toBe(200);
    const cookie2 = (login2.headers.get("Set-Cookie") ?? "").split(";")[0]!;

    const bootAfterLogin = await h.req("GET", "/api/v1/admin/bootstrap", {
      headers: { Cookie: cookie2 },
    });
    expect(bootAfterLogin.status).toBe(200);
    expect(bootAfterLogin.headers.get("X-YG-Cache")).toBe("HIT");

    const auditRes = await h.req("GET", "/api/v1/admin/audit?action=auth.admin_login", {
      headers: { Cookie: cookie2 },
    });
    expect(auditRes.status).toBe(200);
    expect((auditRes.json["logs"] as unknown[]).length).toBeGreaterThanOrEqual(2);
  });

  it("supports admin & client avatar/username updates, rejects conflicts and invalid avatars, and runs extended schema DDL once per DB instance", async () => {
    const h = makeHarness();
    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: {
        username: "admin",
        email: "admin@ygvpn.example",
        password: "AdminPassword!1",
      },
    });
    const adminLogin = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "admin",
        password: "AdminPassword!1",
        clientType: "web-admin",
      },
    });
    const cookie = (adminLogin.headers.get("Set-Cookie") ?? "").split(";")[0]!;

    // Extended schema migration ran once for this DB instance and does not repeat on subsequent requests
    const ddlCountAfterInit = h.db.queryLog.filter((q) =>
      q.startsWith("CREATE TABLE IF NOT EXISTS traffic_usage_monthly")
    ).length;
    expect(ddlCountAfterInit).toBe(1);

    // Admin rejects invalid avatarId on account creation
    const badAcc = await h.req("POST", "/api/v1/admin/accounts", {
      headers: { Cookie: cookie },
      body: {
        username: "alice",
        email: "alice@ygvpn.example",
        password: "AlicePassword!1",
        avatarId: "A31",
      },
    });
    expect(badAcc.status).toBe(400);

    // Admin creates two accounts: alice with A05 and bob with default empty avatar
    const accAlice = await h.req("POST", "/api/v1/admin/accounts", {
      headers: { Cookie: cookie },
      body: {
        username: "alice",
        email: "alice@ygvpn.example",
        password: "AlicePassword!1",
        avatarId: "A05",
      },
    });
    expect(accAlice.status).toBe(201);
    const aliceData = accAlice.json["account"] as Record<string, unknown>;
    expect(aliceData["avatarId"]).toBe("A05");

    const accBob = await h.req("POST", "/api/v1/admin/accounts", {
      headers: { Cookie: cookie },
      body: {
        username: "bob",
        email: "bob@ygvpn.example",
        password: "BobPassword!1",
      },
    });
    expect(accBob.status).toBe(201);
    expect((accBob.json["account"] as Record<string, unknown>)["avatarId"]).toBe("");

    // Admin updates alice's avatarId and rejects invalid value
    const badAdminPatch = await h.req(
      "PATCH",
      `/api/v1/admin/accounts/${String(aliceData["id"])}`,
      {
        headers: { Cookie: cookie },
        body: { avatarId: "A00" },
      }
    );
    expect(badAdminPatch.status).toBe(400);

    const okAdminPatch = await h.req(
      "PATCH",
      `/api/v1/admin/accounts/${String(aliceData["id"])}`,
      {
        headers: { Cookie: cookie },
        body: { avatarId: "A12" },
      }
    );
    expect(okAdminPatch.status).toBe(200);
    expect((okAdminPatch.json["account"] as Record<string, unknown>)["avatarId"]).toBe("A12");

    // Client login as alice
    const aliceLogin = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "alice",
        password: "AlicePassword!1",
        clientType: "macos",
        deviceFingerprint: "fp-alice-1",
        deviceName: "Alice MacBook",
      },
    });
    expect(aliceLogin.status).toBe(200);
    expect((aliceLogin.json["user"] as Record<string, unknown>)["avatarId"]).toBe("A12");
    const aliceToken = String(aliceLogin.json["accessToken"]);

    // 405 guard on /api/v1/client/profile
    expect(
      (await h.req("GET", "/api/v1/client/profile", { token: aliceToken })).status
    ).toBe(405);

    // Reject empty payload, invalid username, and invalid avatarId
    expect(
      (
        await h.req("PATCH", "/api/v1/client/profile", {
          token: aliceToken,
          body: {},
        })
      ).status
    ).toBe(400);
    expect(
      (
        await h.req("PATCH", "/api/v1/client/profile", {
          token: aliceToken,
          body: { username: "a" },
        })
      ).status
    ).toBe(400);
    expect(
      (
        await h.req("PATCH", "/api/v1/client/profile", {
          token: aliceToken,
          body: { avatarId: "A99" },
        })
      ).status
    ).toBe(400);
    expect(
      (
        await h.req("PATCH", "/api/v1/client/profile", {
          token: aliceToken,
          body: { avatarId: 123 },
        })
      ).status
    ).toBe(400);

    // Username conflict (case-insensitive against bob) returns 409 conflict
    const conflictRes = await h.req("PATCH", "/api/v1/client/profile", {
      token: aliceToken,
      body: { username: "BOB" },
    });
    expect(conflictRes.status).toBe(409);
    expect((conflictRes.json["error"] as Record<string, unknown>)["code"]).toBe(
      "conflict"
    );

    // Populate bootstrap cache so we can verify profile update invalidates it
    await h.req("GET", "/api/v1/admin/bootstrap", { headers: { Cookie: cookie } });
    expect(h.db.state.appCache.some((c) => c.namespace === "bootstrap")).toBe(true);

    // Update username and avatarId together
    const upd1 = await h.req("PATCH", "/api/v1/client/profile", {
      token: aliceToken,
      body: { username: "alice_new", avatarId: "A30" },
    });
    expect(upd1.status).toBe(200);
    const u1 = upd1.json["user"] as Record<string, unknown>;
    expect(u1["username"]).toBe("alice_new");
    expect(u1["avatarId"]).toBe("A30");
    expect(u1["monthlyTraffic"]).toEqual({
      periodMonth: "2026-12",
      rxBytes: 0,
      txBytes: 0,
      totalBytes: 0,
    });
    expect(h.db.state.appCache.some((c) => c.namespace === "bootstrap")).toBe(false);

    // Clear avatar back to empty string without altering username or password/devices
    const upd2 = await h.req("PATCH", "/api/v1/client/profile", {
      token: aliceToken,
      body: { avatarId: "" },
    });
    expect(upd2.status).toBe(200);
    const u2 = upd2.json["user"] as Record<string, unknown>;
    expect(u2["username"]).toBe("alice_new");
    expect(u2["avatarId"]).toBe("");

    // Existing token & password remain intact (sync works and login with new username + old password works)
    const syncAfter = await h.req("GET", "/api/v1/client/sync", {
      token: aliceToken,
    });
    expect(syncAfter.status).toBe(200);
    expect((syncAfter.json["user"] as Record<string, unknown>)["username"]).toBe(
      "alice_new"
    );

    const relogin = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "alice_new",
        password: "AlicePassword!1",
        clientType: "macos",
        deviceFingerprint: "fp-alice-1",
      },
    });
    expect(relogin.status).toBe(200);

    // Audit log recorded client.profile_updated
    expect(
      h.db.state.auditLogs.filter((l) => l.action === "client.profile_updated")
        .length
    ).toBe(2);

    // Still only 1 DDL execution for the whole test
    expect(
      h.db.queryLog.filter((q) =>
        q.startsWith("CREATE TABLE IF NOT EXISTS traffic_usage_monthly")
      ).length
    ).toBe(1);
  });

  it("changes client password with current password check, keeps current device alive, revokes other devices, and notifies node agent", async () => {
    const h = makeHarness({
      NODE_AGENT_URL: "https://agent.ygvpn.example",
      NODE_AGENT_SECRET: "agent-secret-at-least-16-chars",
    });
    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: {
        username: "admin",
        email: "admin@ygvpn.example",
        password: "AdminPassword!1",
      },
    });
    const adminLogin = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "admin",
        password: "AdminPassword!1",
        clientType: "web-admin",
      },
    });
    const cookie = (adminLogin.headers.get("Set-Cookie") ?? "").split(";")[0]!;

    await h.req("POST", "/api/v1/admin/accounts", {
      headers: { Cookie: cookie },
      body: {
        username: "carol",
        email: "carol@ygvpn.example",
        password: "OldPassword!1",
        maxDevices: 3,
      },
    });

    // Login on two devices
    const devA = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "carol",
        password: "OldPassword!1",
        clientType: "macos",
        deviceFingerprint: "fp-carol-a",
        deviceName: "Carol Studio",
        wgPublicKey: "wg-pub-carol-a",
      },
    });
    const devB = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "carol",
        password: "OldPassword!1",
        clientType: "macos",
        deviceFingerprint: "fp-carol-b",
        deviceName: "Carol Air",
        wgPublicKey: "wg-pub-carol-b",
      },
    });
    expect(devA.status).toBe(200);
    expect(devB.status).toBe(200);
    const tokenA = String(devA.json["accessToken"]);
    const tokenB = String(devB.json["accessToken"]);
    const refreshB = String(devB.json["refreshToken"]);
    const devAId = String((devA.json["device"] as Record<string, unknown>)["id"]);

    // 405 guard
    expect(
      (await h.req("GET", "/api/v1/client/password", { token: tokenA })).status
    ).toBe(405);

    // Wrong current password -> 401 invalid_credentials
    const wrongCur = await h.req("POST", "/api/v1/client/password", {
      token: tokenA,
      body: { currentPassword: "WrongPassword!", newPassword: "NewPassword!2" },
    });
    expect(wrongCur.status).toBe(401);
    expect((wrongCur.json["error"] as Record<string, unknown>)["code"]).toBe(
      "invalid_credentials"
    );

    // Too short new password -> 400
    const shortNew = await h.req("POST", "/api/v1/client/password", {
      token: tokenA,
      body: { currentPassword: "OldPassword!1", newPassword: "12345" },
    });
    expect(shortNew.status).toBe(400);

    // Warm bootstrap cache
    await h.req("GET", "/api/v1/admin/bootstrap", { headers: { Cookie: cookie } });
    expect(h.db.state.appCache.some((c) => c.namespace === "bootstrap")).toBe(true);

    const deleteCallsBefore = agentCallsCount(h.agentCalls, "DELETE");

    // Valid password change on Device A -> revokes Device B, keeps Device A active
    const okChange = await h.req("POST", "/api/v1/client/password", {
      token: tokenA,
      body: { currentPassword: "OldPassword!1", newPassword: "NewPassword!2" },
    });
    expect(okChange.status).toBe(200);
    expect(okChange.json["ok"]).toBe(true);
    expect(okChange.json["revokedOtherDevices"]).toBe(1);
    const remainingDevices = okChange.json["devices"] as Array<
      Record<string, unknown>
    >;
    expect(remainingDevices).toHaveLength(1);
    expect(remainingDevices[0]!["id"]).toBe(devAId);
    expect(remainingDevices[0]!["isCurrent"]).toBe(true);
    expect(h.db.state.appCache.some((c) => c.namespace === "bootstrap")).toBe(false);

    // NodeAgent received DELETE peer only for Device B
    expect(agentCallsCount(h.agentCalls, "DELETE")).toBe(deleteCallsBefore + 1);
    const deleteCall = h.agentCalls.find((c) => c.method === "DELETE");
    expect(deleteCall?.url).toContain("wg-pub-carol-b");

    // Device A continues working; Device B access & refresh tokens are revoked
    expect(
      (await h.req("GET", "/api/v1/client/sync", { token: tokenA })).status
    ).toBe(200);
    const syncB = await h.req("GET", "/api/v1/client/sync", { token: tokenB });
    expect(syncB.status).toBe(401);
    expect((syncB.json["error"] as Record<string, unknown>)["code"]).toBe(
      "token_expired"
    );
    const refB = await h.req("POST", "/api/v1/auth/refresh", {
      body: { refreshToken: refreshB },
    });
    expect(refB.status).toBe(401);

    // Old password rejected, new password works
    const oldLogin = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "carol",
        password: "OldPassword!1",
        clientType: "macos",
        deviceFingerprint: "fp-carol-c",
      },
    });
    expect(oldLogin.status).toBe(401);

    const newLogin = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "carol",
        password: "NewPassword!2",
        clientType: "macos",
        deviceFingerprint: "fp-carol-c",
      },
    });
    expect(newLogin.status).toBe(200);

    // Audit log recorded client.password_changed with revokedOtherDevices
    const pwAudit = h.db.state.auditLogs.find(
      (l) => l.action === "client.password_changed"
    );
    expect(pwAudit).toBeDefined();
    expect((pwAudit?.detail as Record<string, unknown>)["revokedOtherDevices"]).toBe(1);
  });

  it("accumulates monthly traffic deltas, enforces node auth & cross-month isolation, updates node quota with 80%/100% warnings, and aggregates bootstrap & node views", async () => {
    const h = makeHarness();
    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: {
        username: "admin",
        email: "admin@ygvpn.example",
        password: "AdminPassword!1",
      },
    });
    const adminLogin = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "admin",
        password: "AdminPassword!1",
        clientType: "web-admin",
      },
    });
    const cookie = (adminLogin.headers.get("Set-Cookie") ?? "").split(";")[0]!;

    // Reject out-of-range node quotas (<1GB, >100TB, non-integer)
    expect(
      (
        await h.req("POST", "/api/v1/admin/nodes", {
          headers: { Cookie: cookie },
          body: {
            id: "bad-q-small",
            name: "Bad Small",
            wireGuardConfig: SAMPLE_WG,
            monthlyQuotaBytes: 999_999_999,
          },
        })
      ).status
    ).toBe(400);
    expect(
      (
        await h.req("POST", "/api/v1/admin/nodes", {
          headers: { Cookie: cookie },
          body: {
            id: "bad-q-big",
            name: "Bad Big",
            wireGuardConfig: SAMPLE_WG,
            monthlyQuotaBytes: 100_000_000_000_001,
          },
        })
      ).status
    ).toBe(400);

    // Create node-1 (default 1 TB) and node-2 (200 GB)
    const n1Res = await h.req("POST", "/api/v1/admin/nodes", {
      headers: { Cookie: cookie },
      body: {
        id: "jp-traffic-01",
        name: "Japan 01",
        regionCode: "JP",
        wireGuardConfig: SAMPLE_WG,
      },
    });
    expect(n1Res.status).toBe(201);
    const n1 = n1Res.json["node"] as Record<string, unknown>;
    expect(n1["monthlyQuotaBytes"]).toBe(1_000_000_000_000);
    expect((n1["monthlyTraffic"] as Record<string, unknown>)["warningLevel"]).toBe("normal");

    const n2Res = await h.req("POST", "/api/v1/admin/nodes", {
      headers: { Cookie: cookie },
      body: {
        id: "sg-traffic-02",
        name: "Singapore 02",
        regionCode: "SG",
        wireGuardConfig: SAMPLE_WG,
        monthlyQuotaBytes: 200_000_000_000,
      },
    });
    expect(n2Res.status).toBe(201);
    expect((n2Res.json["node"] as Record<string, unknown>)["monthlyQuotaBytes"]).toBe(
      200_000_000_000
    );

    // Create two users: u1 -> [jp-traffic-01], u2 -> [jp-traffic-01, sg-traffic-02]
    await h.req("POST", "/api/v1/admin/accounts", {
      headers: { Cookie: cookie },
      body: {
        username: "u1",
        email: "u1@ygvpn.example",
        password: "UserPass!1",
        avatarId: "A01",
        nodeIds: ["jp-traffic-01"],
      },
    });
    await h.req("POST", "/api/v1/admin/accounts", {
      headers: { Cookie: cookie },
      body: {
        username: "u2",
        email: "u2@ygvpn.example",
        password: "UserPass!2",
        avatarId: "A02",
        nodeIds: ["jp-traffic-01", "sg-traffic-02"],
      },
    });

    const u1Login = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "u1",
        password: "UserPass!1",
        clientType: "macos",
        deviceFingerprint: "fp-u1",
      },
    });
    const u2Login = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "u2",
        password: "UserPass!2",
        clientType: "macos",
        deviceFingerprint: "fp-u2",
      },
    });
    const u1Token = String(u1Login.json["accessToken"]);
    const u2Token = String(u2Login.json["accessToken"]);

    // 405 guard
    expect(
      (await h.req("GET", "/api/v1/client/traffic", { token: u1Token })).status
    ).toBe(405);

    // Reject unauthorized node (403) and invalid deltas (400)
    const unauthNode = await h.req("POST", "/api/v1/client/traffic", {
      token: u1Token,
      body: { nodeId: "sg-traffic-02", rxDelta: 1000, txDelta: 500 },
    });
    expect(unauthNode.status).toBe(403);
    expect((unauthNode.json["error"] as Record<string, unknown>)["code"]).toBe(
      "forbidden"
    );

    expect(
      (
        await h.req("POST", "/api/v1/client/traffic", {
          token: u1Token,
          body: { nodeId: "jp-traffic-01", rxDelta: -1, txDelta: 0 },
        })
      ).status
    ).toBe(400);
    expect(
      (
        await h.req("POST", "/api/v1/client/traffic", {
          token: u1Token,
          body: { nodeId: "jp-traffic-01", rxDelta: 500_000_000_001, txDelta: 0 },
        })
      ).status
    ).toBe(400);
    expect(
      (
        await h.req("POST", "/api/v1/client/traffic", {
          token: u1Token,
          body: { nodeId: "jp-traffic-01", rxDelta: 1.5, txDelta: 0 },
        })
      ).status
    ).toBe(400);

    // Zero delta does not write table or invalidate bootstrap cache
    await h.req("GET", "/api/v1/admin/bootstrap", { headers: { Cookie: cookie } });
    const zeroRes = await h.req("POST", "/api/v1/client/traffic", {
      token: u1Token,
      body: { nodeId: "jp-traffic-01", rxDelta: 0, txDelta: 0 },
    });
    expect(zeroRes.status).toBe(200);
    expect(h.db.state.trafficUsageMonthly).toHaveLength(0);
    expect(h.db.state.appCache.some((c) => c.namespace === "bootstrap")).toBe(true);

    // Warm client_sync cache for u1 before traffic increments
    const syncWarm = await h.req("GET", "/api/v1/client/sync", { token: u1Token });
    expect(syncWarm.status).toBe(200);
    expect(syncWarm.headers.get("X-YG-Cache")).toBe("MISS");

    // u1 reports 500 GB then 300 GB on jp-traffic-01 -> 800 GB / 1 TB (80% warning)
    const rep1 = await h.req("POST", "/api/v1/client/traffic", {
      token: u1Token,
      body: {
        nodeId: "jp-traffic-01",
        rxDelta: 300_000_000_000,
        txDelta: 200_000_000_000,
      },
    });
    expect(rep1.status).toBe(200);
    expect(rep1.json["periodMonth"]).toBe("2026-12");
    expect((rep1.json["nodeMonthly"] as Record<string, unknown>)["warningLevel"]).toBe(
      "normal"
    );

    const rep2 = await h.req("POST", "/api/v1/client/traffic", {
      token: u1Token,
      body: {
        nodeId: "jp-traffic-01",
        rxDelta: 250_000_000_000,
        txDelta: 50_000_000_000,
      },
    });
    expect(rep2.status).toBe(200);
    expect(rep2.json["userMonthly"]).toEqual({
      periodMonth: "2026-12",
      rxBytes: 550_000_000_000,
      txBytes: 250_000_000_000,
      totalBytes: 800_000_000_000,
    });
    expect(rep2.json["nodeMonthly"]).toEqual({
      periodMonth: "2026-12",
      rxBytes: 550_000_000_000,
      txBytes: 250_000_000_000,
      totalBytes: 800_000_000_000,
      monthlyQuotaBytes: 1_000_000_000_000,
      usagePercent: 80,
      warningLevel: "warning",
    });

    // u2 reports 200 GB on jp-traffic-01 -> node total hits 1 TB (100% exceeded)
    const rep3 = await h.req("POST", "/api/v1/client/traffic", {
      token: u2Token,
      body: {
        nodeId: "jp-traffic-01",
        rxDelta: 150_000_000_000,
        txDelta: 50_000_000_000,
      },
    });
    expect(rep3.status).toBe(200);
    expect((rep3.json["nodeMonthly"] as Record<string, unknown>)["usagePercent"]).toBe(
      100
    );
    expect((rep3.json["nodeMonthly"] as Record<string, unknown>)["warningLevel"]).toBe(
      "exceeded"
    );

    // u2 reports 170 GB on sg-traffic-02 (200 GB quota -> 85% warning)
    const rep4 = await h.req("POST", "/api/v1/client/traffic", {
      token: u2Token,
      body: {
        nodeId: "sg-traffic-02",
        rxDelta: 100_000_000_000,
        txDelta: 70_000_000_000,
      },
    });
    expect(rep4.status).toBe(200);
    expect((rep4.json["nodeMonthly"] as Record<string, unknown>)["usagePercent"]).toBe(
      85
    );
    expect((rep4.json["nodeMonthly"] as Record<string, unknown>)["warningLevel"]).toBe(
      "warning"
    );

    // Client sync hits node config cache but still returns live traffic totals & node/device breakdowns
    const syncLive = await h.req("GET", "/api/v1/client/sync", { token: u1Token });
    expect(syncLive.status).toBe(200);
    expect(syncLive.headers.get("X-YG-Cache")).toBe("HIT");
    expect(syncLive.json["periodMonth"]).toBe("2026-12");
    expect(syncLive.json["monthlyTraffic"]).toEqual({
      periodMonth: "2026-12",
      rxBytes: 550_000_000_000,
      txBytes: 250_000_000_000,
      totalBytes: 800_000_000_000,
    });
    expect((syncLive.json["user"] as Record<string, unknown>)["monthlyTraffic"]).toEqual(
      syncLive.json["monthlyTraffic"]
    );
    const syncNodes = syncLive.json["nodes"] as Array<Record<string, unknown>>;
    expect(syncNodes[0]!["monthlyQuotaBytes"]).toBe(1_000_000_000_000);
    expect(syncNodes[0]!["monthlyTraffic"]).toEqual({
      periodMonth: "2026-12",
      rxBytes: 700_000_000_000,
      txBytes: 300_000_000_000,
      totalBytes: 1_000_000_000_000,
      monthlyQuotaBytes: 1_000_000_000_000,
      usagePercent: 100,
      warningLevel: "exceeded",
    });
    const syncDevices = syncLive.json["devices"] as Array<Record<string, unknown>>;
    expect(syncDevices[0]!["monthlyTraffic"]).toEqual({
      periodMonth: "2026-12",
      rxBytes: 550_000_000_000,
      txBytes: 250_000_000_000,
      totalBytes: 800_000_000_000,
    });

    // Admin bootstrap aggregates all nodes, accounts, nodeTraffic, devices, and stats
    const boot = await h.req("GET", "/api/v1/admin/bootstrap", {
      headers: { Cookie: cookie },
    });
    expect(boot.status).toBe(200);
    expect(boot.headers.get("X-YG-Cache")).toBe("MISS");
    const stats = boot.json["stats"] as Record<string, unknown>;
    expect(stats["periodMonth"]).toBe("2026-12");
    expect(stats["totalMonthlyTrafficBytes"]).toBe(1_170_000_000_000);
    expect(stats["totalMonthlyQuotaBytes"]).toBe(1_200_000_000_000);
    expect(stats["quotaWarningNodes"]).toBe(1);
    expect(stats["quotaExceededNodes"]).toBe(1);

    const bootAccounts = boot.json["accounts"] as Array<Record<string, unknown>>;
    const bootU1 = bootAccounts.find((a) => a["username"] === "u1")!;
    const bootU2 = bootAccounts.find((a) => a["username"] === "u2")!;
    expect(bootU1["avatarId"]).toBe("A01");
    expect((bootU1["monthlyTraffic"] as Record<string, unknown>)["totalBytes"]).toBe(
      800_000_000_000
    );
    expect(bootU1["nodeTraffic"]).toEqual([
      {
        nodeId: "jp-traffic-01",
        rxBytes: 550_000_000_000,
        txBytes: 250_000_000_000,
        totalBytes: 800_000_000_000,
      },
    ]);
    expect((bootU2["monthlyTraffic"] as Record<string, unknown>)["totalBytes"]).toBe(
      370_000_000_000
    );
    expect(bootU2["nodeTraffic"]).toEqual([
      {
        nodeId: "jp-traffic-01",
        rxBytes: 150_000_000_000,
        txBytes: 50_000_000_000,
        totalBytes: 200_000_000_000,
      },
      {
        nodeId: "sg-traffic-02",
        rxBytes: 100_000_000_000,
        txBytes: 70_000_000_000,
        totalBytes: 170_000_000_000,
      },
    ]);

    // GET /api/v1/admin/nodes and /api/v1/admin/nodes/:id include live monthlyTraffic
    const listNodes = await h.req("GET", "/api/v1/admin/nodes", {
      headers: { Cookie: cookie },
    });
    expect(listNodes.status).toBe(200);
    const listJp = (listNodes.json["nodes"] as Array<Record<string, unknown>>).find(
      (n) => n["id"] === "jp-traffic-01"
    )!;
    expect((listJp["monthlyTraffic"] as Record<string, unknown>)["warningLevel"]).toBe(
      "exceeded"
    );

    const getJp = await h.req("GET", "/api/v1/admin/nodes/jp-traffic-01", {
      headers: { Cookie: cookie },
    });
    expect(getJp.status).toBe(200);
    expect(
      ((getJp.json["node"] as Record<string, unknown>)["monthlyTraffic"] as Record<
        string,
        unknown
      >)["totalBytes"]
    ).toBe(1_000_000_000_000);

    // PATCH node quota to 2 TB -> recalculates usagePercent (50% normal) and bumps affected users' sync_version
    const syncVerBefore = Number(bootU1["syncVersion"]);
    const patchQuota = await h.req("PATCH", "/api/v1/admin/nodes/jp-traffic-01", {
      headers: { Cookie: cookie },
      body: { monthlyQuotaBytes: 2_000_000_000_000 },
    });
    expect(patchQuota.status).toBe(200);
    expect(patchQuota.json["affectedUsers"]).toBe(2);
    const patchedNode = patchQuota.json["node"] as Record<string, unknown>;
    expect(patchedNode["monthlyQuotaBytes"]).toBe(2_000_000_000_000);
    expect(patchedNode["monthlyTraffic"]).toEqual({
      periodMonth: "2026-12",
      rxBytes: 700_000_000_000,
      txBytes: 300_000_000_000,
      totalBytes: 1_000_000_000_000,
      monthlyQuotaBytes: 2_000_000_000_000,
      usagePercent: 50,
      warningLevel: "normal",
    });

    const syncAfterQuota = await h.req("GET", "/api/v1/client/sync", {
      token: u1Token,
    });
    expect(syncAfterQuota.status).toBe(200);
    expect(syncAfterQuota.json["syncVersion"]).toBe(syncVerBefore + 1);

    // Cross-month isolation: advance from 2026-12-06T12:00:00Z into 2027-01 (Asia/Shanghai)
    // Refresh bootstrap cache in 2026-12 first to confirm month change busts cached payload
    await h.req("GET", "/api/v1/admin/bootstrap", { headers: { Cookie: cookie } });
    const daysToJan2027Ms = 26 * 24 * 60 * 60 * 1000;
    h.advanceMs(daysToJan2027Ms);

    // Re-login because access/session tokens expire after 26 days
    const adminLoginJan = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "admin",
        password: "AdminPassword!1",
        clientType: "web-admin",
      },
    });
    const cookieJan = (adminLoginJan.headers.get("Set-Cookie") ?? "").split(";")[0]!;
    const u1LoginJan = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "u1",
        password: "UserPass!1",
        clientType: "macos",
        deviceFingerprint: "fp-u1",
      },
    });
    const u1TokenJan = String(u1LoginJan.json["accessToken"]);

    const bootJan = await h.req("GET", "/api/v1/admin/bootstrap", {
      headers: { Cookie: cookieJan },
    });
    expect(bootJan.status).toBe(200);
    expect(bootJan.headers.get("X-YG-Cache")).toBe("MISS");
    const statsJan = bootJan.json["stats"] as Record<string, unknown>;
    expect(statsJan["periodMonth"]).toBe("2027-01");
    expect(statsJan["totalMonthlyTrafficBytes"]).toBe(0);
    expect(statsJan["quotaWarningNodes"]).toBe(0);
    expect(statsJan["quotaExceededNodes"]).toBe(0);

    const repJan = await h.req("POST", "/api/v1/client/traffic", {
      token: u1TokenJan,
      body: { nodeId: "jp-traffic-01", rxDelta: 1_000_000, txDelta: 2_000_000 },
    });
    expect(repJan.status).toBe(200);
    expect(repJan.json["periodMonth"]).toBe("2027-01");
    expect(repJan.json["userMonthly"]).toEqual({
      periodMonth: "2027-01",
      rxBytes: 1_000_000,
      txBytes: 2_000_000,
      totalBytes: 3_000_000,
    });
  });

  it("parses Clash YAML stats accurately, enforces 4MB size limit, and blocks SSRF URLs & unsafe redirects", async () => {
    const sampleYaml = `mixed-port: 7890
proxies:
  - name: "JP-01"
    type: vless
    server: 198.51.100.1
    port: 443
  - name: "SG-02"
    type: hysteria2
    server: 198.51.100.2
    port: 443
  - { name: "US-03", type: ss, server: 198.51.100.3, port: 8388 }

proxy-groups:
  - name: Proxies
    type: select
    proxies:
      - JP-01
      - SG-02
      - US-03
  - name: AI
    type: url-test
    proxies:
      - JP-01
      - US-03

rules:
  - DOMAIN-SUFFIX,openai.com,AI
  - DOMAIN-SUFFIX,google.com,Proxies
  - GEOIP,CN,DIRECT
  - MATCH,Proxies
`;
    const parsed = parseClashSubscriptionYaml(sampleYaml);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.proxyCount).toBe(3);
      expect(parsed.groupCount).toBe(2);
      expect(parsed.ruleCount).toBe(4);
    }

    expect(parseClashSubscriptionYaml("").ok).toBe(false);
    expect(parseClashSubscriptionYaml("<html>404 Not Found</html>").ok).toBe(false);
    const tooLarge = `proxies:\n  - name: big\n# ${"a".repeat(4 * 1024 * 1024 + 16)}`;
    expect(parseClashSubscriptionYaml(tooLarge).ok).toBe(false);

    const ui = parseSubscriptionUserinfo(
      "upload=1024; download=2048; total=1048576; expire=1798761600"
    );
    expect(ui.uploadBytes).toBe(1024);
    expect(ui.downloadBytes).toBe(2048);
    expect(ui.totalBytes).toBe(1048576);
    expect(ui.expireAt).toBe("2027-01-01T00:00:00.000Z");

    // SSRF targets must all be rejected
    const blockedUrls = [
      "file:///etc/passwd",
      "ftp://example.com/sub.yaml",
      "http://localhost/sub.yaml",
      "https://myhost.local/sub.yaml",
      "http://127.0.0.1/sub.yaml",
      "http://127.0.1.5:8080/sub.yaml",
      "http://10.0.0.1/sub.yaml",
      "http://172.16.0.1/sub.yaml",
      "http://172.31.255.254/sub.yaml",
      "http://192.168.1.1/sub.yaml",
      "http://169.254.169.254/latest/meta-data/",
      "http://0.0.0.0/sub.yaml",
      "http://[::1]/sub.yaml",
      "http://[fc00::1]/sub.yaml",
      "http://[fd12:3456::1]/sub.yaml",
      "http://[fe80::1]/sub.yaml",
      "http://[::ffff:127.0.0.1]/sub.yaml",
      "http://[::ffff:169.254.169.254]/latest/meta-data/",
    ];
    for (const u of blockedUrls) {
      expect(validateSubscriptionUrl(u).ok, `expected SSRF block for ${u}`).toBe(
        false
      );
    }

    expect(validateSubscriptionUrl("https://sub.example.com/api/v1/subscribe?t=1").ok).toBe(
      true
    );
    expect(validateSubscriptionUrl("http://203.0.113.10/clash.yaml").ok).toBe(true);

    // End-to-end API SSRF check: neither direct private URL nor 302 redirect to metadata is allowed
    const fetchedUrls: string[] = [];
    const h = makeHarness(
      {},
      {
        subscriptionFetch: async (input) => {
          const url = String(input);
          fetchedUrls.push(url);
          if (url === "https://public.example.com/redirect-to-meta") {
            return new Response(null, {
              status: 302,
              headers: { Location: "http://169.254.169.254/latest/meta-data/" },
            });
          }
          return new Response(sampleYaml, { status: 200 });
        },
      }
    );

    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: { username: "admin", email: "admin@ygvpn.example", password: "AdminPassword!1" },
    });
    const login = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "admin", password: "AdminPassword!1", clientType: "web-admin" },
    });
    const cookie = (login.headers.get("Set-Cookie") ?? "").split(";")[0]!;

    const directSsrf = await h.req("POST", "/api/v1/admin/subscriptions", {
      headers: { Cookie: cookie },
      body: {
        name: "Evil Metadata",
        sourceType: "url",
        sourceUrl: "http://169.254.169.254/latest/meta-data/",
      },
    });
    expect(directSsrf.status).toBe(400);
    expect(fetchedUrls).toHaveLength(0);

    const redirectSsrf = await h.req("POST", "/api/v1/admin/subscriptions", {
      headers: { Cookie: cookie },
      body: {
        name: "Evil Redirect",
        sourceType: "url",
        sourceUrl: "https://public.example.com/redirect-to-meta",
      },
    });
    expect(redirectSsrf.status).toBe(400);
    expect(fetchedUrls).toEqual(["https://public.example.com/redirect-to-meta"]);
  });

  it("supports full subscription CRUD, remote refresh, user assignment/revocation, default auto-assign, and safe /client/sync delivery without sourceUrl", async () => {
    const yamlV1 = `proxies:
  - name: Tokyo-A
    type: vless
    server: 198.51.100.10
    port: 443
  - name: Singapore-B
    type: hysteria2
    server: 198.51.100.11
    port: 443
proxy-groups:
  - name: Proxies
    type: select
    proxies:
      - Tokyo-A
      - Singapore-B
rules:
  - DOMAIN-SUFFIX,openai.com,Proxies
  - MATCH,Proxies
`;
    const yamlV2 = `proxies:
  - name: Tokyo-A
    type: vless
    server: 198.51.100.10
    port: 443
  - name: Singapore-B
    type: hysteria2
    server: 198.51.100.11
    port: 443
  - name: US-C
    type: trojan
    server: 198.51.100.12
    port: 443
proxy-groups:
  - name: Proxies
    type: select
    proxies:
      - Tokyo-A
      - Singapore-B
      - US-C
  - name: AI
    type: select
    proxies:
      - US-C
rules:
  - DOMAIN-SUFFIX,openai.com,AI
  - DOMAIN-SUFFIX,anthropic.com,AI
  - MATCH,Proxies
`;
    let remoteVersion = 1;
    let seenUserAgent = "";
    const h = makeHarness(
      {},
      {
        subscriptionFetch: async (input, init) => {
          const hdrs = new Headers(init?.headers);
          seenUserAgent = hdrs.get("user-agent") ?? "";
          if (String(input) === "https://sub.example.com/corp?secret=top-secret-token") {
            return new Response(remoteVersion === 1 ? yamlV1 : yamlV2, {
              status: 200,
              headers: {
                "Content-Type": "text/yaml; charset=utf-8",
                "Subscription-Userinfo":
                  remoteVersion === 1
                    ? "upload=1000; download=2000; total=100000; expire=1798761600"
                    : "upload=5000; download=9000; total=200000; expire=1830297600",
              },
            });
          }
          return new Response("not found", { status: 404 });
        },
      }
    );

    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: { username: "admin", email: "admin@ygvpn.example", password: "AdminPassword!1" },
    });
    const adminLogin = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "admin", password: "AdminPassword!1", clientType: "web-admin" },
    });
    const cookie = (adminLogin.headers.get("Set-Cookie") ?? "").split(";")[0]!;

    // 405 Method-Not-Allowed checks on subscription routes
    const badMethod1 = await h.req("PUT", "/api/v1/admin/subscriptions", {
      headers: { Cookie: cookie },
    });
    expect(badMethod1.status).toBe(405);
    const badMethod2 = await h.req("GET", "/api/v1/admin/subscriptions/sub_x/refresh", {
      headers: { Cookie: cookie },
    });
    expect(badMethod2.status).toBe(405);

    // 1. Create a default active remote URL subscription
    const createUrlSub = await h.req("POST", "/api/v1/admin/subscriptions", {
      headers: { Cookie: cookie },
      body: {
        name: "公司专线订阅",
        sourceType: "url",
        sourceUrl: "https://sub.example.com/corp?secret=top-secret-token",
        isDefault: true,
      },
    });
    expect(createUrlSub.status).toBe(201);
    expect(seenUserAgent.toLowerCase()).toContain("clash");
    const urlSub = createUrlSub.json["subscription"] as Record<string, unknown>;
    const urlSubId = String(urlSub["id"]);
    expect(urlSub["name"]).toBe("公司专线订阅");
    expect(urlSub["sourceType"]).toBe("url");
    expect(urlSub["proxyCount"]).toBe(2);
    expect(urlSub["groupCount"]).toBe(1);
    expect(urlSub["ruleCount"]).toBe(2);
    expect(urlSub["uploadBytes"]).toBe(1000);
    expect(urlSub["downloadBytes"]).toBe(2000);
    expect(urlSub["totalBytes"]).toBe(100000);
    expect(urlSub["expireAt"]).toBe("2027-01-01T00:00:00Z");
    expect(urlSub["isDefault"]).toBe(true);
    expect(urlSub["rawYaml"]).toBeUndefined();
    const initialHash = String(urlSub["contentHash"]);
    expect(initialHash).toMatch(/^[0-9a-f]{64}$/);

    // 2. Create a disabled default subscription (must NOT auto-assign to new users)
    const createDisabledDefault = await h.req("POST", "/api/v1/admin/subscriptions", {
      headers: { Cookie: cookie },
      body: {
        name: "停用的默认订阅",
        sourceType: "paste",
        rawYaml: yamlV1,
        status: "disabled",
        isDefault: true,
      },
    });
    expect(createDisabledDefault.status).toBe(201);

    // 3. Create an uploaded subscription (non-default)
    const createUploadSub = await h.req("POST", "/api/v1/admin/subscriptions", {
      headers: { Cookie: cookie },
      body: {
        name: "研发专用订阅",
        sourceType: "upload",
        rawYaml: yamlV2,
        isDefault: false,
      },
    });
    expect(createUploadSub.status).toBe(201);
    const uploadSub = createUploadSub.json["subscription"] as Record<string, unknown>;
    const uploadSubId = String(uploadSub["id"]);
    expect(uploadSub["proxyCount"]).toBe(3);
    expect(uploadSub["groupCount"]).toBe(2);
    expect(uploadSub["ruleCount"]).toBe(3);

    // List omits rawYaml; Detail includes rawYaml
    const listRes = await h.req("GET", "/api/v1/admin/subscriptions", {
      headers: { Cookie: cookie },
    });
    expect(listRes.status).toBe(200);
    const listed = listRes.json["subscriptions"] as Array<Record<string, unknown>>;
    expect(listed).toHaveLength(3);
    for (const item of listed) {
      expect(item["rawYaml"]).toBeUndefined();
    }

    const detailRes = await h.req("GET", `/api/v1/admin/subscriptions/${urlSubId}`, {
      headers: { Cookie: cookie },
    });
    expect(detailRes.status).toBe(200);
    expect((detailRes.json["subscription"] as Record<string, unknown>)["rawYaml"]).toBe(
      yamlV1
    );

    // Refresh on non-URL subscription must fail with 400
    const badRefresh = await h.req(
      "POST",
      `/api/v1/admin/subscriptions/${uploadSubId}/refresh`,
      { headers: { Cookie: cookie } }
    );
    expect(badRefresh.status).toBe(400);

    // 4. Create new VPN user alice -> auto-assigned ONLY active default subscription
    const accRes = await h.req("POST", "/api/v1/admin/accounts", {
      headers: { Cookie: cookie },
      body: {
        username: "alice",
        email: "alice@ygvpn.example",
        password: "AlicePassword!1",
      },
    });
    expect(accRes.status).toBe(201);
    const alice = accRes.json["account"] as Record<string, unknown>;
    const aliceId = String(alice["id"]);
    expect(alice["subscriptionIds"]).toEqual([urlSubId]);

    // Bootstrap includes subscriptions list and per-account subscriptionIds
    const bootRes = await h.req("GET", "/api/v1/admin/bootstrap", {
      headers: { Cookie: cookie },
    });
    expect(bootRes.status).toBe(200);
    const bootSubs = bootRes.json["subscriptions"] as Array<Record<string, unknown>>;
    expect(bootSubs).toHaveLength(3);
    const bootAccounts = bootRes.json["accounts"] as Array<Record<string, unknown>>;
    const bootAlice = bootAccounts.find((a) => a["id"] === aliceId)!;
    expect(bootAlice["subscriptionIds"]).toEqual([urlSubId]);

    // 5. Alice logs in on macOS and calls /api/v1/client/sync
    const aliceLogin = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "alice",
        password: "AlicePassword!1",
        clientType: "macos",
        deviceFingerprint: "fp-alice-sub",
        deviceName: "Alice Mac",
      },
    });
    expect(aliceLogin.status).toBe(200);
    const aliceToken = String(aliceLogin.json["accessToken"]);

    const sync1 = await h.req("GET", "/api/v1/client/sync", { token: aliceToken });
    expect(sync1.status).toBe(200);
    expect(sync1.json["syncVersion"]).toBe(1);
    const syncSubs1 = sync1.json["subscriptions"] as Array<Record<string, unknown>>;
    expect(syncSubs1).toHaveLength(1);
    const sub1 = syncSubs1[0]!;
    expect(sub1["id"]).toBe(urlSubId);
    expect(sub1["name"]).toBe("公司专线订阅");
    expect(sub1["rawYaml"]).toBe(yamlV1);
    expect(sub1["contentHash"]).toBe(initialHash);
    expect(sub1["proxyCount"]).toBe(2);
    expect(sub1["groupCount"]).toBe(1);
    expect(sub1["ruleCount"]).toBe(2);
    expect(sub1["uploadBytes"]).toBe(1000);
    expect(sub1["downloadBytes"]).toBe(2000);
    expect(sub1["totalBytes"]).toBe(100000);
    expect(sub1["expireAt"]).toBe("2027-01-01T00:00:00Z");
    expect(typeof sub1["updatedAt"]).toBe("string");
    // Security invariant: sourceUrl MUST NEVER be exposed to clients
    expect("sourceUrl" in sub1).toBe(false);
    expect("source_url" in sub1).toBe(false);
    expect(JSON.stringify(sync1.json)).not.toContain("top-secret-token");

    // 6. Grant second subscription via PUT /accounts/:id/subscriptions/:subId -> bumps syncVersion
    const grantRes = await h.req(
      "PUT",
      `/api/v1/admin/accounts/${aliceId}/subscriptions/${uploadSubId}`,
      { headers: { Cookie: cookie } }
    );
    expect(grantRes.status).toBe(200);
    expect(grantRes.json["syncVersion"]).toBe(2);
    expect((grantRes.json["subscriptionIds"] as string[]).sort()).toEqual(
      [urlSubId, uploadSubId].sort()
    );

    const sync2 = await h.req("GET", "/api/v1/client/sync", { token: aliceToken });
    expect(sync2.status).toBe(200);
    expect(sync2.json["syncVersion"]).toBe(2);
    expect((sync2.json["subscriptions"] as Array<Record<string, unknown>>)).toHaveLength(2);

    // 7. Refresh remote URL subscription -> updates YAML, stats, userinfo, hash & bumps syncVersion
    remoteVersion = 2;
    const refreshRes = await h.req(
      "POST",
      `/api/v1/admin/subscriptions/${urlSubId}/refresh`,
      { headers: { Cookie: cookie } }
    );
    expect(refreshRes.status).toBe(200);
    expect(refreshRes.json["affectedUsers"]).toBe(1);
    const refreshedSub = refreshRes.json["subscription"] as Record<string, unknown>;
    expect(refreshedSub["proxyCount"]).toBe(3);
    expect(refreshedSub["groupCount"]).toBe(2);
    expect(refreshedSub["ruleCount"]).toBe(3);
    expect(refreshedSub["uploadBytes"]).toBe(5000);
    expect(refreshedSub["downloadBytes"]).toBe(9000);
    expect(refreshedSub["totalBytes"]).toBe(200000);
    expect(refreshedSub["contentHash"]).not.toBe(initialHash);

    const sync3 = await h.req("GET", "/api/v1/client/sync", { token: aliceToken });
    expect(sync3.status).toBe(200);
    expect(sync3.json["syncVersion"]).toBe(3);
    const syncedUrlSub = (sync3.json["subscriptions"] as Array<Record<string, unknown>>).find(
      (s) => s["id"] === urlSubId
    )!;
    expect(syncedUrlSub["rawYaml"]).toBe(yamlV2);
    expect(syncedUrlSub["contentHash"]).toBe(refreshedSub["contentHash"]);
    expect("sourceUrl" in syncedUrlSub).toBe(false);

    // 8. Disable urlSub -> disappears from /client/sync and bumps syncVersion
    const disableRes = await h.req("PATCH", `/api/v1/admin/subscriptions/${urlSubId}`, {
      headers: { Cookie: cookie },
      body: { status: "disabled" },
    });
    expect(disableRes.status).toBe(200);
    expect(disableRes.json["affectedUsers"]).toBe(1);

    const sync4 = await h.req("GET", "/api/v1/client/sync", { token: aliceToken });
    expect(sync4.status).toBe(200);
    expect(sync4.json["syncVersion"]).toBe(4);
    const syncSubs4 = sync4.json["subscriptions"] as Array<Record<string, unknown>>;
    expect(syncSubs4.map((s) => s["id"])).toEqual([uploadSubId]);

    // 9. Revoke uploadSub via DELETE /accounts/:id/subscriptions/:subId -> empty subscriptions & bumps syncVersion
    const revokeRes = await h.req(
      "DELETE",
      `/api/v1/admin/accounts/${aliceId}/subscriptions/${uploadSubId}`,
      { headers: { Cookie: cookie } }
    );
    expect(revokeRes.status).toBe(200);
    expect(revokeRes.json["syncVersion"]).toBe(5);

    const sync5 = await h.req("GET", "/api/v1/client/sync", { token: aliceToken });
    expect(sync5.status).toBe(200);
    expect(sync5.json["syncVersion"]).toBe(5);
    expect(sync5.json["subscriptions"]).toEqual([]);

    // 10. Batch assign via PATCH assignedUserIds & delete subscription -> bumps syncVersion
    const batchAssign = await h.req("PATCH", `/api/v1/admin/subscriptions/${uploadSubId}`, {
      headers: { Cookie: cookie },
      body: { assignedUserIds: [aliceId] },
    });
    expect(batchAssign.status).toBe(200);
    expect(batchAssign.json["affectedUsers"]).toBe(1);

    const delRes = await h.req("DELETE", `/api/v1/admin/subscriptions/${uploadSubId}`, {
      headers: { Cookie: cookie },
    });
    expect(delRes.status).toBe(200);
    expect(delRes.json["affectedUsers"]).toBe(1);

    const sync6 = await h.req("GET", "/api/v1/client/sync", { token: aliceToken });
    expect(sync6.status).toBe(200);
    expect(sync6.json["syncVersion"]).toBe(7);
    expect(sync6.json["subscriptions"]).toEqual([]);

    // Verify subscription audit logs were recorded
    const auditActions = h.db.state.auditLogs.map((l) => l.action);
    expect(auditActions).toContain("admin.subscription_created");
    expect(auditActions).toContain("admin.subscription_updated");
    expect(auditActions).toContain("admin.subscription_refreshed");
    expect(auditActions).toContain("admin.subscription_deleted");
    expect(auditActions).toContain("admin.account_subscription_granted");
    expect(auditActions).toContain("admin.account_subscription_revoked");
  });

  it("extracts safe TCP probe targets for multi-protocol and pure WireGuard nodes", () => {
    expect(isPublicProbeHost("172.237.6.124")).toBe(true);
    expect(isPublicProbeHost("203.0.113.10")).toBe(true);
    expect(isPublicProbeHost("2600:3c18::2000:c6ff:fe03:d12c")).toBe(true);
    expect(isPublicProbeHost("edge.example.com")).toBe(true);
    expect(isPublicProbeHost("127.0.0.1")).toBe(false);
    expect(isPublicProbeHost("10.0.0.1")).toBe(false);
    expect(isPublicProbeHost("192.168.1.1")).toBe(false);
    expect(isPublicProbeHost("172.16.0.10")).toBe(false);
    expect(isPublicProbeHost("169.254.169.254")).toBe(false);
    expect(isPublicProbeHost("::1")).toBe(false);
    expect(isPublicProbeHost("fe80::1")).toBe(false);
    expect(isPublicProbeHost("fc00::1")).toBe(false);
    expect(isPublicProbeHost("::ffff:127.0.0.1")).toBe(false);
    expect(isPublicProbeHost("localhost")).toBe(false);
    expect(isPublicProbeHost("router.local")).toBe(false);

    const baseRow: NodeRow = {
      id: "jp-1",
      name: "Japan 01",
      region_code: "JP",
      server_label: "Tokyo",
      exit_ip: "172.237.6.124",
      status: "online",
      latency_ms: null,
      protocols: ["WireGuard", "Hysteria2", "VLESS"],
      wireguard_config: SAMPLE_WG,
      extra_proxies_yaml: `  - name: "JP-Hy2-v6"
    type: hysteria2
    server: 2600:3c18::2000:c6ff:fe03:d12c
    port: 443
  - name: "JP-Reality-v6"
    type: vless
    server: 2600:3c18::2000:c6ff:fe03:d12c
    port: 443
    network: tcp
  - name: "JP-Reality-v4"
    type: vless
    server: 172.237.6.124
    port: 443
    network: tcp`,
      protocol_type: "WireGuard",
      endpoint_host: "2600:3c18::2000:c6ff:fe03:d12c",
      endpoint_port: 51820,
      relay_json: null,
      sort_order: 10,
      monthly_quota_bytes: 1_000_000_000_000,
      created_at: "2026-12-06T12:00:00Z",
      updated_at: "2026-12-06T12:00:00Z",
    };

    const multiTargets = extractNodeProbeTargets(baseRow);
    expect(multiTargets.map((t) => `${t.hostname}:${t.port}:${t.protocol}`)).toEqual([
      "172.237.6.124:443:VLESS",
      "2600:3c18::2000:c6ff:fe03:d12c:443:VLESS",
    ]);

    // Pure WireGuard node falls back to TCP 443, 22, 80 on exit_ip (IPv4 preferred over IPv6)
    const pureWgRow: NodeRow = {
      ...baseRow,
      extra_proxies_yaml: null,
      protocols: ["WireGuard"],
    };
    const wgTargets = extractNodeProbeTargets(pureWgRow);
    expect(wgTargets.map((t) => `${t.hostname}:${t.port}`)).toEqual([
      "172.237.6.124:443",
      "172.237.6.124:22",
      "172.237.6.124:80",
    ]);

    // Private host & blocked port 25 are excluded
    const privateRow: NodeRow = {
      ...baseRow,
      exit_ip: "10.0.0.5",
      endpoint_host: "127.0.0.1",
      endpoint_port: 25,
      wireguard_config: `[Interface]\nPrivateKey=A\n[Peer]\nEndpoint = 192.168.1.1:51820`,
      extra_proxies_yaml: `  - name: "Bad"\n    type: vless\n    server: 192.168.1.2\n    port: 443`,
      relay_json: { host: "172.237.6.124", user: "ops", port: 25 },
    };
    expect(extractNodeProbeTargets(privateRow)).toEqual([]);
  });

  it("probes admin node TCP latency, persists result and cache without bumping user syncVersion", async () => {
    const probeCalls: Array<{ hostname: string; port: number }> = [];
    const probeMap = new Map<string, { ok: boolean; latencyMs: number | null; error?: string }>([
      ["172.237.6.124:443", { ok: false, latencyMs: null, error: "连接超时" }],
      ["2600:3c18::2000:c6ff:fe03:d12c:443", { ok: true, latencyMs: 64 }],
      ["203.0.113.10:443", { ok: false, latencyMs: null, error: "连接超时" }],
      ["203.0.113.10:22", { ok: false, latencyMs: null, error: "目标端口拒绝连接" }],
      ["203.0.113.10:80", { ok: false, latencyMs: null, error: "连接超时" }],
    ]);

    const h = makeHarness(
      {},
      {
        probeTcp: async (hostname, port) => {
          probeCalls.push({ hostname, port });
          return probeMap.get(`${hostname}:${port}`) ?? { ok: false, latencyMs: null, error: "连接超时" };
        },
      }
    );

    // Bootstrap admin and login
    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: { username: "admin", email: "admin@example.com", password: "AdminPassword!1" },
    });
    const login = await h.req("POST", "/api/v1/auth/login", {
      body: { identifier: "admin", password: "AdminPassword!1", clientType: "web-admin" },
    });
    const cookie = (login.headers.get("Set-Cookie") ?? "").split(";")[0]!;

    // Unauthenticated & wrong HTTP method guards
    const unauth = await h.req("POST", "/api/v1/admin/nodes/jp-probe/probe");
    expect(unauth.status).toBe(401);
    const badMethod = await h.req("GET", "/api/v1/admin/nodes/jp-probe/probe", {
      headers: { Cookie: cookie },
    });
    expect(badMethod.status).toBe(405);

    // Non-existent node -> 404
    const missing = await h.req("POST", "/api/v1/admin/nodes/missing-node/probe", {
      headers: { Cookie: cookie },
    });
    expect(missing.status).toBe(404);

    // Create multi-protocol node (v4 fails, v6 succeeds with 64ms)
    const created1 = await h.req("POST", "/api/v1/admin/nodes", {
      headers: { Cookie: cookie },
      body: {
        id: "jp-probe",
        name: "Japan Probe",
        regionCode: "JP",
        exitIP: "172.237.6.124",
        wireGuardConfig: SAMPLE_WG,
        extraProxiesYAML: `  - name: "JP-Reality-v4"
    type: vless
    server: 172.237.6.124
    port: 443
    network: tcp
  - name: "JP-Reality-v6"
    type: vless
    server: 2600:3c18::2000:c6ff:fe03:d12c
    port: 443
    network: tcp`,
      },
    });
    expect(created1.status).toBe(201);

    // Create user assigned to jp-probe to verify sync_version stays unchanged after probe
    const userRes = await h.req("POST", "/api/v1/admin/accounts", {
      headers: { Cookie: cookie },
      body: {
        username: "alice",
        email: "alice@example.com",
        password: "AlicePassword!1",
        nodeIds: ["jp-probe"],
      },
    });
    expect(userRes.status).toBe(201);
    const syncVersionBefore = h.db.state.users[0]!.sync_version;

    // Warm bootstrap cache before probing
    const boot1 = await h.req("GET", "/api/v1/admin/bootstrap", {
      headers: { Cookie: cookie },
    });
    expect(boot1.status).toBe(200);

    // Probe jp-probe -> falls back from v4 to v6 and succeeds with 64ms
    const probeOk = await h.req("POST", "/api/v1/admin/nodes/jp-probe/probe", {
      headers: { Cookie: cookie },
    });
    expect(probeOk.status).toBe(200);
    const okNode = probeOk.json["node"] as Record<string, unknown>;
    const okProbe = probeOk.json["probe"] as Record<string, unknown>;
    expect(okProbe["ok"]).toBe(true);
    expect(okProbe["latencyMs"]).toBe(64);
    expect(okProbe["target"]).toBe("[2600:3c18::2000:c6ff:fe03:d12c]:443");
    expect(okProbe["protocol"]).toBe("VLESS");
    expect(okNode["latencyMs"]).toBe(64);
    expect(probeCalls).toEqual([
      { hostname: "172.237.6.124", port: 443 },
      { hostname: "2600:3c18::2000:c6ff:fe03:d12c", port: 443 },
    ]);

    // DB and node_probe cache updated, user sync_version untouched
    expect(h.db.state.nodes.find((n) => n.id === "jp-probe")?.latency_ms).toBe(64);
    expect(h.db.state.users[0]!.sync_version).toBe(syncVersionBefore);
    const probeCache = h.db.state.appCache.find((c) => c.cache_key === "node:probe:jp-probe");
    expect((probeCache?.payload as Record<string, unknown>)["latencyMs"]).toBe(64);

    // Bootstrap cache invalidated -> reflects new latencyMs immediately
    const boot2 = await h.req("GET", "/api/v1/admin/bootstrap", {
      headers: { Cookie: cookie },
    });
    const bootNodes = boot2.json["nodes"] as Array<Record<string, unknown>>;
    expect(bootNodes.find((n) => n["id"] === "jp-probe")?.["latencyMs"]).toBe(64);

    // Create unreachable node -> probe persists -1 (timeout)
    const created2 = await h.req("POST", "/api/v1/admin/nodes", {
      headers: { Cookie: cookie },
      body: {
        id: "sg-timeout",
        name: "SG Timeout",
        regionCode: "SG",
        exitIP: "203.0.113.10",
        extraProxiesYAML: SAMPLE_EXTRA_YAML,
      },
    });
    expect(created2.status).toBe(201);

    const probeTimeout = await h.req("POST", "/api/v1/admin/nodes/sg-timeout/probe", {
      headers: { Cookie: cookie },
    });
    expect(probeTimeout.status).toBe(200);
    const timeoutProbe = probeTimeout.json["probe"] as Record<string, unknown>;
    const timeoutNode = probeTimeout.json["node"] as Record<string, unknown>;
    expect(timeoutProbe["ok"]).toBe(false);
    expect(timeoutProbe["latencyMs"]).toBe(-1);
    expect(timeoutNode["latencyMs"]).toBe(-1);
    expect(h.db.state.nodes.find((n) => n.id === "sg-timeout")?.latency_ms).toBe(-1);

    // Node with only private/non-public host -> ok:false, latencyMs:null, no DB corruption
    const created3 = await h.req("POST", "/api/v1/admin/nodes", {
      headers: { Cookie: cookie },
      body: {
        id: "lan-only",
        name: "LAN Only",
        regionCode: "OTHER",
        exitIP: "10.0.0.8",
        wireGuardConfig: `[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.66.66.2/32\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nEndpoint = 192.168.1.9:51820\nAllowedIPs = 0.0.0.0/0`,
      },
    });
    expect(created3.status).toBe(201);

    const probeLan = await h.req("POST", "/api/v1/admin/nodes/lan-only/probe", {
      headers: { Cookie: cookie },
    });
    expect(probeLan.status).toBe(200);
    expect((probeLan.json["probe"] as Record<string, unknown>)["ok"]).toBe(false);
    expect((probeLan.json["probe"] as Record<string, unknown>)["latencyMs"]).toBeNull();
    expect(h.db.state.nodes.find((n) => n.id === "lan-only")?.latency_ms).toBeNull();
  });

  it("handles Clash YAML edge cases: quoted # comments, trailing commas, empty shells rejected, providers-only allowed", () => {
    const quotedAndTrailing = `proxies: [{name: "香港 #01", type: vless, server: 198.51.100.1, port: 443}, {name: '台湾 #02', type: trojan, server: 198.51.100.2, port: 443},] # inline tail comment
proxy-groups: [{name: "组 #1", type: select, proxies: ["香港 #01", "台湾 #02",]},] # group comment
rules: ["DOMAIN,example.com,组 #1", "MATCH,DIRECT",] # rule comment
`;
    const parsed = parseClashSubscriptionYaml(quotedAndTrailing);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.proxyCount).toBe(2);
      expect(parsed.groupCount).toBe(1);
      expect(parsed.ruleCount).toBe(2);
    }

    // Empty shells without providers must be rejected
    expect(parseClashSubscriptionYaml("proxies: []").ok).toBe(false);
    expect(
      parseClashSubscriptionYaml("proxies: []\nproxy-groups: []\nrules: []\n").ok
    ).toBe(false);
    expect(parseClashSubscriptionYaml("proxies:\n").ok).toBe(false);

    // Pure proxy-providers / rule-providers config must be accepted
    const providersOnly = `proxy-providers:
  corp-airport:
    type: http
    url: https://provider.example.com/clash.yaml
    interval: 3600
`;
    const providersParsed = parseClashSubscriptionYaml(providersOnly);
    expect(providersParsed.ok).toBe(true);
    if (providersParsed.ok) {
      expect(providersParsed.proxyCount).toBe(0);
      expect(providersParsed.groupCount).toBe(0);
      expect(providersParsed.ruleCount).toBe(0);
    }
  });

  it("blocks IPv6 transition/reserved prefixes and single-label/.home.arpa hosts across URL and probe guards, preserves 302 userinfo, clamps BIGINT overflow, cancels redirect bodies, and maps stream timeouts to 502", async () => {
    // Extended SSRF & probe blocklist
    const extraBlockedUrls = [
      "http://[64:ff9b::127.0.0.1]/sub.yaml",
      "http://[64:ff9b::7f00:1]/sub.yaml",
      "http://[64:ff9b:1::1]/sub.yaml",
      "http://[::ffff:0:127.0.0.1]/sub.yaml",
      "http://[::ffff:0:7f00:1]/sub.yaml",
      "http://[::ffff:8.8.8.8]/sub.yaml",
      "http://[2002:7f00:1::]/sub.yaml",
      "http://[fec0::1]/sub.yaml",
      "http://[100::1]/sub.yaml",
      "http://metadata/computeMetadata/v1/",
      "http://intranet/sub.yaml",
      "https://router.home.arpa/sub.yaml",
      "http://home.arpa/sub.yaml",
    ];
    for (const u of extraBlockedUrls) {
      expect(validateSubscriptionUrl(u).ok, `expected SSRF block for ${u}`).toBe(
        false
      );
    }

    const extraBlockedProbeHosts = [
      "64:ff9b::127.0.0.1",
      "64:ff9b:1::1",
      "::ffff:0:127.0.0.1",
      "2002:7f00:1::",
      "fec0::1",
      "100::1",
      "metadata",
      "router.home.arpa",
    ];
    for (const host of extraBlockedProbeHosts) {
      expect(isPublicProbeHost(host), `expected probe block for ${host}`).toBe(
        false
      );
    }

    // Clamp unlimited-traffic Subscription-Userinfo values to Number.MAX_SAFE_INTEGER (fits PostgreSQL BIGINT)
    const clamped = parseSubscriptionUserinfo(
      "upload=99999999999999999999; download=88888888888888888888; total=99999999999999999999; expire=1798761600"
    );
    expect(clamped.uploadBytes).toBe(Number.MAX_SAFE_INTEGER);
    expect(clamped.downloadBytes).toBe(Number.MAX_SAFE_INTEGER);
    expect(clamped.totalBytes).toBe(Number.MAX_SAFE_INTEGER);
    expect(Number.isSafeInteger(clamped.totalBytes)).toBe(true);
    expect(clamped.expireAt).toBe("2027-01-01T00:00:00.000Z");

    // 302 redirect carries Subscription-Userinfo while final 200 omits it; 302 body must be cancelled
    let redirectBodyCancelled = false;
    const validYaml = `proxies:\n  - name: "香港 #01"\n    type: vless\n    server: 198.51.100.1\n    port: 443\n`;
    const redirectFetch: typeof fetch = async (input) => {
      const u = String(input);
      if (u === "https://sub.example.com/start") {
        const redirectStream = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new TextEncoder().encode("redirecting..."));
          },
          cancel() {
            redirectBodyCancelled = true;
          },
        });
        return new Response(redirectStream, {
          status: 302,
          headers: {
            Location: "https://cdn.example.com/final.yaml",
            "Subscription-Userinfo":
              "upload=1234; download=5678; total=99999999999999999999; expire=1798761600",
          },
        });
      }
      return new Response(validYaml, { status: 200 });
    };

    const fetched = await fetchRemoteSubscription(
      "https://sub.example.com/start",
      redirectFetch
    );
    expect(fetched.ok).toBe(true);
    expect(redirectBodyCancelled).toBe(true);
    if (fetched.ok) {
      expect(fetched.uploadBytes).toBe(1234);
      expect(fetched.downloadBytes).toBe(5678);
      expect(fetched.totalBytes).toBe(Number.MAX_SAFE_INTEGER);
      expect(fetched.expireAt).toBe("2027-01-01T00:00:00.000Z");
    }

    // Stream read failure / abort maps to HTTP 502 (not 400)
    const failingStreamFetch: typeof fetch = async () => {
      const brokenStream = new ReadableStream<Uint8Array>({
        pull() {
          throw new Error("socket timed out while reading body");
        },
      });
      return new Response(brokenStream, { status: 200 });
    };
    const streamErrRes = await fetchRemoteSubscription(
      "https://sub.example.com/slow",
      failingStreamFetch
    );
    expect(streamErrRes.ok).toBe(false);
    if (!streamErrRes.ok) {
      expect(streamErrRes.status).toBe(502);
    }
  });

  it("supports >1MiB..<=4MiB YAML upload/edit (6MiB body cap), avoids caching >512KiB YAML in app_cache, handles URL/paste edits & unchanged rawYaml without spurious sync bumps, and guards concurrent refresh", async () => {
    const yamlV1 = `proxies:
  - name: "Node-A"
    type: vless
    server: 198.51.100.1
    port: 443
rules:
  - MATCH,DIRECT
`;
    const yamlV2 = `proxies:
  - name: "Node-B"
    type: trojan
    server: 198.51.100.2
    port: 443
  - name: "Node-C"
    type: ss
    server: 198.51.100.3
    port: 8388
rules:
  - DOMAIN,example.com,DIRECT
  - MATCH,DIRECT
`;
    const fetchLog: string[] = [];
    let onRefreshFetch: (() => Promise<void>) | null = null;
    const h = makeHarness(
      {},
      {
        subscriptionFetch: async (input) => {
          const url = String(input);
          fetchLog.push(url);
          if (onRefreshFetch) {
            const cb = onRefreshFetch;
            onRefreshFetch = null;
            await cb();
          }
          if (url === "https://sub.example.com/v1") {
            return new Response(yamlV1, {
              status: 200,
              headers: {
                "Subscription-Userinfo":
                  "upload=100; download=200; total=1000; expire=1798761600",
              },
            });
          }
          if (url === "https://sub.example.com/v2") {
            return new Response(yamlV2, {
              status: 200,
              headers: {
                "Subscription-Userinfo":
                  "upload=500; download=800; total=5000; expire=1830297600",
              },
            });
          }
          return new Response("not found", { status: 404 });
        },
      }
    );

    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: {
        username: "admin",
        email: "admin@ygvpn.example",
        password: "AdminPassword!1",
      },
    });
    const adminLogin = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "admin",
        password: "AdminPassword!1",
        clientType: "web-admin",
      },
    });
    const cookie = (adminLogin.headers.get("Set-Cookie") ?? "").split(";")[0]!;

    // 1. Upload > 1 MiB and <= 4 MiB YAML via 6 MiB body cap, then edit with 1.8 MiB YAML
    const padding15 = `# ${"x".repeat(1_500_000)}\n`;
    const largeYaml15 = `${yamlV1}${padding15}`;
    const createLarge = await h.req("POST", "/api/v1/admin/subscriptions", {
      headers: { Cookie: cookie },
      body: {
        name: "大体积订阅",
        sourceType: "upload",
        rawYaml: largeYaml15,
        isDefault: false,
      },
    });
    expect(createLarge.status).toBe(201);
    const largeSubId = String(
      (createLarge.json["subscription"] as Record<string, unknown>)["id"]
    );

    const largeYaml18 = `${yamlV2}# ${"y".repeat(1_800_000)}\n`;
    const editLarge = await h.req(
      "PATCH",
      `/api/v1/admin/subscriptions/${largeSubId}`,
      {
        headers: { Cookie: cookie },
        body: { rawYaml: largeYaml18 },
      }
    );
    expect(editLarge.status).toBe(200);
    expect(
      (editLarge.json["subscription"] as Record<string, unknown>)["proxyCount"]
    ).toBe(2);

    // > 4 MiB YAML still rejected with 400
    const overLimit = await h.req("POST", "/api/v1/admin/subscriptions", {
      headers: { Cookie: cookie },
      body: {
        name: "超限订阅",
        sourceType: "upload",
        rawYaml: `${yamlV1}# ${"z".repeat(4 * 1024 * 1024 + 64)}\n`,
      },
    });
    expect(overLimit.status).toBe(400);

    // 2. Create a URL subscription (default) and assign a VPN user
    const createUrl = await h.req("POST", "/api/v1/admin/subscriptions", {
      headers: { Cookie: cookie },
      body: {
        name: "URL 订阅",
        sourceType: "url",
        sourceUrl: "https://sub.example.com/v1",
        isDefault: true,
      },
    });
    expect(createUrl.status).toBe(201);
    const urlSubId = String(
      (createUrl.json["subscription"] as Record<string, unknown>)["id"]
    );

    const userRes = await h.req("POST", "/api/v1/admin/accounts", {
      headers: { Cookie: cookie },
      body: {
        username: "bob",
        email: "bob@ygvpn.example",
        password: "BobPassword!1",
        subscriptionIds: [urlSubId, largeSubId],
      },
    });
    expect(userRes.status).toBe(201);
    const bobId = String(
      (userRes.json["account"] as Record<string, unknown>)["id"]
    );
    expect(
      (userRes.json["account"] as Record<string, unknown>)["syncVersion"]
    ).toBe(1);

    // Verify /api/v1/client/sync skips caching >512KiB rawYaml in app_cache while delivering full payload
    const bobLogin = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "bob",
        password: "BobPassword!1",
        clientType: "macos",
        deviceFingerprint: "fp-bob-sub",
      },
    });
    expect(bobLogin.status).toBe(200);
    const bobToken = String(bobLogin.json["accessToken"]);

    const syncBig1 = await h.req("GET", "/api/v1/client/sync", {
      token: bobToken,
    });
    expect(syncBig1.status).toBe(200);
    const syncBigSubs1 = syncBig1.json["subscriptions"] as Array<
      Record<string, unknown>
    >;
    expect(
      syncBigSubs1.find((s) => s["id"] === largeSubId)?.["rawYaml"]
    ).toBe(largeYaml18);
    const cachedSyncEntry = h.db.state.appCache.find(
      (c) => c.namespace === "client_sync"
    );
    expect(cachedSyncEntry).toBeDefined();
    expect(
      (cachedSyncEntry?.payload as Record<string, unknown>)["subscriptionsOmitted"]
    ).toBe(true);
    expect(
      (cachedSyncEntry?.payload as Record<string, unknown>)["subscriptions"]
    ).toBeUndefined();

    // Second sync hits node cache and still fetches fresh large subscriptions
    const syncBig2 = await h.req("GET", "/api/v1/client/sync", {
      token: bobToken,
    });
    expect(syncBig2.status).toBe(200);
    expect(syncBig2.headers.get("X-YG-Cache")).toBe("HIT");
    expect(
      (syncBig2.json["subscriptions"] as Array<Record<string, unknown>>).find(
        (s) => s["id"] === largeSubId
      )?.["rawYaml"]
    ).toBe(largeYaml18);

    // 3. PATCH with unchanged rawYaml + only isDefault changed: must NOT refetch and must NOT bump syncVersion
    const fetchCountBeforeUnchanged = fetchLog.length;
    const patchUnchanged = await h.req(
      "PATCH",
      `/api/v1/admin/subscriptions/${urlSubId}`,
      {
        headers: { Cookie: cookie },
        body: {
          isDefault: false,
          rawYaml: yamlV1,
        },
      }
    );
    expect(patchUnchanged.status).toBe(200);
    expect(patchUnchanged.json["affectedUsers"]).toBe(0);
    expect(fetchLog.length).toBe(fetchCountBeforeUnchanged);
    expect(h.db.state.users.find((u) => u.id === bobId)?.sync_version).toBe(1);

    // 4. PATCH metadata without rawYaml must NOT read or write raw_yaml column
    const qStart = h.db.queryLog.length;
    const patchMetaOnly = await h.req(
      "PATCH",
      `/api/v1/admin/subscriptions/${urlSubId}`,
      {
        headers: { Cookie: cookie },
        body: { isDefault: true },
      }
    );
    expect(patchMetaOnly.status).toBe(200);
    expect(patchMetaOnly.json["affectedUsers"]).toBe(0);
    const metaPatchQueries = h.db.queryLog.slice(qStart);
    expect(metaPatchQueries.some((q) => q.includes("raw_yaml"))).toBe(false);

    // 5. PATCH changing sourceUrl (even when legacy client accidentally resends old unchanged rawYaml) MUST refetch v2 and bump syncVersion
    const patchUrl = await h.req(
      "PATCH",
      `/api/v1/admin/subscriptions/${urlSubId}`,
      {
        headers: { Cookie: cookie },
        body: {
          sourceType: "url",
          sourceUrl: "https://sub.example.com/v2",
          rawYaml: yamlV1,
        },
      }
    );
    expect(patchUrl.status).toBe(200);
    expect(patchUrl.json["affectedUsers"]).toBe(1);
    const patchedUrlSub = patchUrl.json["subscription"] as Record<
      string,
      unknown
    >;
    expect(patchedUrlSub["proxyCount"]).toBe(2);
    expect(patchedUrlSub["uploadBytes"]).toBe(500);
    expect(patchedUrlSub["downloadBytes"]).toBe(800);
    expect(patchedUrlSub["totalBytes"]).toBe(5000);
    expect(h.db.state.users.find((u) => u.id === bobId)?.sync_version).toBe(2);

    // 6. Switch url -> paste clears traffic stats, expireAt, lastFetchedAt, and sourceUrl while preserving rawYaml
    const switchToPaste = await h.req(
      "PATCH",
      `/api/v1/admin/subscriptions/${urlSubId}`,
      {
        headers: { Cookie: cookie },
        body: { sourceType: "paste" },
      }
    );
    expect(switchToPaste.status).toBe(200);
    const pastedSub = switchToPaste.json["subscription"] as Record<
      string,
      unknown
    >;
    expect(pastedSub["sourceType"]).toBe("paste");
    expect(pastedSub["sourceUrl"]).toBeNull();
    expect(pastedSub["uploadBytes"]).toBe(0);
    expect(pastedSub["downloadBytes"]).toBe(0);
    expect(pastedSub["totalBytes"]).toBe(0);
    expect(pastedSub["expireAt"]).toBeNull();
    expect(pastedSub["lastFetchedAt"]).toBeNull();
    expect(
      h.db.state.subscriptions.find((s) => s.id === urlSubId)?.raw_yaml
    ).toBe(yamlV2);

    // 7. Switch paste -> url refetches remote v1 and restores traffic metadata
    const switchBackUrl = await h.req(
      "PATCH",
      `/api/v1/admin/subscriptions/${urlSubId}`,
      {
        headers: { Cookie: cookie },
        body: {
          sourceType: "url",
          sourceUrl: "https://sub.example.com/v1",
        },
      }
    );
    expect(switchBackUrl.status).toBe(200);
    const backUrlSub = switchBackUrl.json["subscription"] as Record<
      string,
      unknown
    >;
    expect(backUrlSub["sourceType"]).toBe("url");
    expect(backUrlSub["proxyCount"]).toBe(1);
    expect(backUrlSub["uploadBytes"]).toBe(100);
    expect(backUrlSub["totalBytes"]).toBe(1000);

    // 8. Concurrent sourceUrl change during refresh returns 409 conflict without clobbering newer URL data
    onRefreshFetch = async () => {
      const target = h.db.state.subscriptions.find((s) => s.id === urlSubId);
      if (target) {
        target.source_url = "https://sub.example.com/v2";
      }
    };
    const conflictRefresh = await h.req(
      "POST",
      `/api/v1/admin/subscriptions/${urlSubId}/refresh`,
      { headers: { Cookie: cookie } }
    );
    expect(conflictRefresh.status).toBe(409);
  });

  it("supports explicit empty subscriptionIds on POST /accounts, skips sync_version bump on unchanged PATCH /accounts subscriptionIds, records subscriptionName on revoke, and blocks non-admin access with 403", async () => {
    const sampleYaml = `proxies:\n  - name: "Tokyo-1"\n    type: vless\n    server: 198.51.100.10\n    port: 443\n`;
    const h = makeHarness();

    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: {
        username: "admin",
        email: "admin@ygvpn.example",
        password: "AdminPassword!1",
      },
    });
    const adminLogin = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "admin",
        password: "AdminPassword!1",
        clientType: "web-admin",
      },
    });
    const cookie = (adminLogin.headers.get("Set-Cookie") ?? "").split(";")[0]!;

    // Create an active default subscription
    const defSubRes = await h.req("POST", "/api/v1/admin/subscriptions", {
      headers: { Cookie: cookie },
      body: {
        name: "默认公司订阅",
        sourceType: "paste",
        rawYaml: sampleYaml,
        isDefault: true,
      },
    });
    expect(defSubRes.status).toBe(201);
    const defSubId = String(
      (defSubRes.json["subscription"] as Record<string, unknown>)["id"]
    );

    // 1. POST /accounts with explicit subscriptionIds: [] overrides active default subscription
    const noSubUser = await h.req("POST", "/api/v1/admin/accounts", {
      headers: { Cookie: cookie },
      body: {
        username: "nosub",
        email: "nosub@ygvpn.example",
        password: "UserPass!1",
        subscriptionIds: [],
      },
    });
    expect(noSubUser.status).toBe(201);
    const nosubAcc = noSubUser.json["account"] as Record<string, unknown>;
    const nosubId = String(nosubAcc["id"]);
    expect(nosubAcc["subscriptionIds"]).toEqual([]);
    expect(nosubAcc["syncVersion"]).toBe(1);

    // Assign default sub via PATCH -> bumps syncVersion to 2
    const patchAddSub = await h.req("PATCH", `/api/v1/admin/accounts/${nosubId}`, {
      headers: { Cookie: cookie },
      body: { subscriptionIds: [defSubId] },
    });
    expect(patchAddSub.status).toBe(200);
    expect(
      (patchAddSub.json["account"] as Record<string, unknown>)["syncVersion"]
    ).toBe(2);

    // 2. PATCH /accounts with unchanged subscriptionIds must NOT delete/reinsert and must NOT bump syncVersion
    const qBefore = h.db.queryLog.length;
    const patchSameSub = await h.req("PATCH", `/api/v1/admin/accounts/${nosubId}`, {
      headers: { Cookie: cookie },
      body: { subscriptionIds: [defSubId] },
    });
    expect(patchSameSub.status).toBe(200);
    expect(
      (patchSameSub.json["account"] as Record<string, unknown>)["syncVersion"]
    ).toBe(2);
    const sameQueries = h.db.queryLog.slice(qBefore);
    expect(
      sameQueries.some((q) => q.startsWith("DELETE FROM user_subscriptions"))
    ).toBe(false);

    // 3. Revoke subscription records subscriptionName in audit log
    const revokeSub = await h.req(
      "DELETE",
      `/api/v1/admin/accounts/${nosubId}/subscriptions/${defSubId}`,
      { headers: { Cookie: cookie } }
    );
    expect(revokeSub.status).toBe(200);
    const revokeAudit = h.db.state.auditLogs.find(
      (l) => l.action === "admin.account_subscription_revoked"
    );
    expect(revokeAudit).toBeDefined();
    expect(
      (revokeAudit?.detail as Record<string, unknown>)["subscriptionName"]
    ).toBe("默认公司订阅");

    // 4. Non-admin client JWT accessing all admin subscription endpoints receives 403
    const clientLogin = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "nosub",
        password: "UserPass!1",
        clientType: "macos",
        deviceFingerprint: "fp-nosub-403",
      },
    });
    expect(clientLogin.status).toBe(200);
    const clientToken = String(clientLogin.json["accessToken"]);

    const adminSubEndpoints: Array<[string, string, unknown?]> = [
      ["GET", "/api/v1/admin/subscriptions"],
      ["POST", "/api/v1/admin/subscriptions", { name: "x", sourceType: "paste", rawYaml: sampleYaml }],
      ["GET", `/api/v1/admin/subscriptions/${defSubId}`],
      ["PATCH", `/api/v1/admin/subscriptions/${defSubId}`, { name: "hacked" }],
      ["POST", `/api/v1/admin/subscriptions/${defSubId}/refresh`],
      ["DELETE", `/api/v1/admin/subscriptions/${defSubId}`],
      ["PUT", `/api/v1/admin/accounts/${nosubId}/subscriptions/${defSubId}`],
      ["DELETE", `/api/v1/admin/accounts/${nosubId}/subscriptions/${defSubId}`],
    ];
    for (const [method, path, body] of adminSubEndpoints) {
      const res = await h.req(method, path, { token: clientToken, body });
      expect(res.status, `expected 403 for non-admin ${method} ${path}`).toBe(403);
    }
  });

  it("ensureExtendedSchema short-circuits lock-free when ready and tolerates concurrent 23505 on CREATE TABLE IF NOT EXISTS", async () => {
    // Already-ready DB: only 1 read-only check query, 0 DDL statements
    const readyDb = new InMemoryControlPlaneDb();
    readyDb.extendedSchemaReady = true;
    await ensureExtendedSchema(readyDb);
    expect(readyDb.queryLog).toHaveLength(1);
    expect(readyDb.queryLog[0]).toContain("to_regclass('traffic_usage_monthly')");
    expect(readyDb.queryLog.some((q) => q.startsWith("ALTER TABLE") || q.startsWith("CREATE TABLE"))).toBe(false);

    // Missing schema with concurrent 23505 race on CREATE TABLE IF NOT EXISTS: succeeds idempotently
    const racingDb = new InMemoryControlPlaneDb();
    racingDb.extendedSchemaReady = false;
    racingDb.failNextCreateTableWithUnique = true;
    await expect(ensureExtendedSchema(racingDb)).resolves.toBeUndefined();
    expect(racingDb.extendedSchemaReady).toBe(true);
    expect(racingDb.failNextCreateTableWithUnique).toBe(false);
  });

  it("prevents duplicate subscriptions on create/update while allowing in-place rename and metadata edits", async () => {
    const yamlA = `proxies:
  - name: "Tokyo-1"
    type: vless
    server: 198.51.100.10
    port: 443
`;
    const yamlB = `proxies:
  - name: "Singapore-2"
    type: hysteria2
    server: 198.51.100.11
    port: 443
`;
    const urlA = "https://sub.example.com/primary";
    const urlB = "https://sub.example.com/backup";

    const h = makeHarness(
      {},
      {
        subscriptionFetch: async (input) => {
          const url = String(input);
          if (url === urlA) {
            return new Response(yamlA, { status: 200 });
          }
          if (url === urlB) {
            return new Response(yamlB, { status: 200 });
          }
          return new Response("not found", { status: 404 });
        },
      }
    );

    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: {
        username: "admin",
        email: "admin@ygvpn.example",
        password: "AdminPassword!1",
      },
    });
    const adminLogin = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "admin",
        password: "AdminPassword!1",
        clientType: "web-admin",
      },
    });
    const cookie = (adminLogin.headers.get("Set-Cookie") ?? "").split(";")[0]!;

    const accRes = await h.req("POST", "/api/v1/admin/accounts", {
      headers: { Cookie: cookie },
      body: {
        username: "alice",
        email: "alice@ygvpn.example",
        password: "AlicePassword!1",
      },
    });
    expect(accRes.status).toBe(201);
    const aliceId = String(
      (accRes.json["account"] as Record<string, unknown>)["id"]
    );

    // 1. Create URL subscription A
    const createA = await h.req("POST", "/api/v1/admin/subscriptions", {
      headers: { Cookie: cookie },
      body: {
        name: "主力远程订阅",
        sourceType: "url",
        sourceUrl: urlA,
      },
    });
    expect(createA.status).toBe(201);
    const subAId = String(
      (createA.json["subscription"] as Record<string, unknown>)["id"]
    );
    expect(h.db.state.subscriptions).toHaveLength(1);

    // Duplicate POST with exact same URL (even wrapped in whitespace & different name) -> 409 conflict
    const dupUrlRes = await h.req("POST", "/api/v1/admin/subscriptions", {
      headers: { Cookie: cookie },
      body: {
        name: "重复提交的远程订阅",
        sourceType: "url",
        sourceUrl: `  ${urlA}  `,
      },
    });
    expect(dupUrlRes.status).toBe(409);
    const dupUrlErr = dupUrlRes.json["error"] as Record<string, unknown>;
    expect(dupUrlErr["code"]).toBe("conflict");
    expect(dupUrlErr["message"]).toBe(
      "该远程订阅地址已存在（主力远程订阅），请直接编辑或刷新原订阅"
    );
    expect(h.db.state.subscriptions).toHaveLength(1);

    // Distinct URL subscription B succeeds
    const createB = await h.req("POST", "/api/v1/admin/subscriptions", {
      headers: { Cookie: cookie },
      body: {
        name: "备用远程订阅",
        sourceType: "url",
        sourceUrl: urlB,
      },
    });
    expect(createB.status).toBe(201);
    const subBId = String(
      (createB.json["subscription"] as Record<string, unknown>)["id"]
    );
    expect(h.db.state.subscriptions).toHaveLength(2);

    // 2. Non-URL (upload / paste) duplicate check: LOWER(name) + content_hash
    const createLocal = await h.req("POST", "/api/v1/admin/subscriptions", {
      headers: { Cookie: cookie },
      body: {
        name: "Team-Sub",
        sourceType: "upload",
        rawYaml: yamlA,
      },
    });
    expect(createLocal.status).toBe(201);
    const localSubId = String(
      (createLocal.json["subscription"] as Record<string, unknown>)["id"]
    );
    expect(h.db.state.subscriptions).toHaveLength(3);

    // Same name (case-insensitive) + same YAML hash via paste -> 409 conflict
    const dupLocalRes = await h.req("POST", "/api/v1/admin/subscriptions", {
      headers: { Cookie: cookie },
      body: {
        name: "team-sub",
        sourceType: "paste",
        rawYaml: yamlA,
      },
    });
    expect(dupLocalRes.status).toBe(409);
    const dupLocalErr = dupLocalRes.json["error"] as Record<string, unknown>;
    expect(dupLocalErr["code"]).toBe("conflict");
    expect(dupLocalErr["message"]).toBe(
      "已存在同名且内容相同的订阅（Team-Sub），请直接编辑原订阅"
    );
    expect(h.db.state.subscriptions).toHaveLength(3);

    // Same name + different YAML content -> allowed (201)
    const sameNameDiffContent = await h.req("POST", "/api/v1/admin/subscriptions", {
      headers: { Cookie: cookie },
      body: {
        name: "Team-Sub",
        sourceType: "paste",
        rawYaml: yamlB,
      },
    });
    expect(sameNameDiffContent.status).toBe(201);
    expect(h.db.state.subscriptions).toHaveLength(4);

    // Different name + same YAML content -> allowed (201)
    const diffNameSameContent = await h.req("POST", "/api/v1/admin/subscriptions", {
      headers: { Cookie: cookie },
      body: {
        name: "Team-Sub-Copy",
        sourceType: "upload",
        rawYaml: yamlA,
      },
    });
    expect(diffNameSameContent.status).toBe(201);
    expect(h.db.state.subscriptions).toHaveLength(5);

    // 3. PATCH URL subscription B to another subscription's URL (urlA) -> 409 conflict, no partial mutation
    const patchBConflict = await h.req(
      "PATCH",
      `/api/v1/admin/subscriptions/${subBId}`,
      {
        headers: { Cookie: cookie },
        body: {
          name: "试图抢占地址",
          sourceType: "url",
          sourceUrl: `  ${urlA}  `,
          assignedUserIds: [aliceId],
        },
      }
    );
    expect(patchBConflict.status).toBe(409);
    const patchBErr = patchBConflict.json["error"] as Record<string, unknown>;
    expect(patchBErr["code"]).toBe("conflict");
    expect(patchBErr["message"]).toBe(
      "该远程订阅地址已被其他订阅使用（主力远程订阅）"
    );
    expect(h.db.state.subscriptions).toHaveLength(5);
    expect(h.db.state.subscriptions.find((s) => s.id === subBId)?.source_url).toBe(
      urlB
    );
    expect(
      h.db.state.userSubscriptions.filter((us) => us.subscription_id === subBId)
    ).toHaveLength(0);

    // PATCH paste/upload subscription switching to URL already used by A -> 409 conflict
    const patchLocalToDupUrl = await h.req(
      "PATCH",
      `/api/v1/admin/subscriptions/${localSubId}`,
      {
        headers: { Cookie: cookie },
        body: {
          sourceType: "url",
          sourceUrl: urlA,
        },
      }
    );
    expect(patchLocalToDupUrl.status).toBe(409);
    expect(
      (patchLocalToDupUrl.json["error"] as Record<string, unknown>)["code"]
    ).toBe("conflict");
    expect(
      (patchLocalToDupUrl.json["error"] as Record<string, unknown>)["message"]
    ).toBe("该远程订阅地址已被其他订阅使用（主力远程订阅）");
    expect(
      h.db.state.subscriptions.find((s) => s.id === localSubId)?.source_type
    ).toBe("upload");

    // 4. PATCH in-place rename / status / assignment / isDefault without changing URL -> 200, exact same count & ID
    const countBeforeEdit = h.db.state.subscriptions.length;
    const renameA = await h.req(
      "PATCH",
      `/api/v1/admin/subscriptions/${subAId}`,
      {
        headers: { Cookie: cookie },
        body: {
          name: "主力远程订阅-已改名",
          sourceType: "url",
          sourceUrl: ` ${urlA} `,
          status: "disabled",
          isDefault: true,
          assignedUserIds: [aliceId],
        },
      }
    );
    expect(renameA.status).toBe(200);
    const updatedA = renameA.json["subscription"] as Record<string, unknown>;
    expect(updatedA["id"]).toBe(subAId);
    expect(updatedA["name"]).toBe("主力远程订阅-已改名");
    expect(updatedA["status"]).toBe("disabled");
    expect(updatedA["isDefault"]).toBe(true);
    expect(updatedA["assignedUserIds"]).toEqual([aliceId]);
    expect(h.db.state.subscriptions).toHaveLength(countBeforeEdit);

    // 5. Legacy duplicate rows already in DB: renaming one in-place without changing URL still succeeds
    const legacyRow = h.db.state.subscriptions.find((s) => s.id === subAId)!;
    h.db.state.subscriptions.push({
      ...legacyRow,
      id: "sub_legacy_dup_0001",
      name: "历史重复订阅",
    });
    const countWithLegacy = h.db.state.subscriptions.length;
    const renameWithLegacy = await h.req(
      "PATCH",
      `/api/v1/admin/subscriptions/${subAId}`,
      {
        headers: { Cookie: cookie },
        body: { name: "主力远程订阅-再次改名" },
      }
    );
    expect(renameWithLegacy.status).toBe(200);
    expect(
      (renameWithLegacy.json["subscription"] as Record<string, unknown>)["name"]
    ).toBe("主力远程订阅-再次改名");
    expect(h.db.state.subscriptions).toHaveLength(countWithLegacy);
  });

  it("extracts subscription proxies safely (block + flow YAML) and supports batched admin latency probing with host:port dedupe, UDP/SSRF skips, and method guards", async () => {
    const sampleSubYaml = `
proxies:
  - name: "🇭🇰 香港 01"
    type: vless
    server: 198.51.100.10
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    ws-opts:
      path: /ws
      headers:
        Host: inner.should.not.override
  - {name: "🇭🇰 香港 02 (复用入口)", type: trojan, server: 198.51.100.10, port: 443, password: "super-secret-password"}
  - {name: "🇯🇵 日本 HY2", type: hysteria2, server: 198.51.100.20, port: 443, password: "hy2-secret"}
  - name: "内网 SSRF 测试"
    type: vmess
    server: 127.0.0.1
    port: 8080
    uuid: 99999999-8888-7777-6666-555555555555
  - name: "直连忽略"
    type: direct
  - {name: "🇺🇸 美国 超时", type: ss, server: 203.0.113.55, port: 8388, password: "ss-secret"}
proxy-groups:
  - name: Proxies
    type: select
    proxies: ["🇭🇰 香港 01", "🇭🇰 香港 02 (复用入口)"]
rules:
  - MATCH,Proxies
`;

    // Pure extraction checks: never exposes secrets, filters direct/reject, marks UDP & private IP unprobeable
    const extracted = extractSubscriptionProxies(sampleSubYaml);
    expect(extracted).toHaveLength(5);
    expect(JSON.stringify(extracted)).not.toContain("super-secret-password");
    expect(JSON.stringify(extracted)).not.toContain("11111111-2222-3333");
    expect(extracted[0]).toMatchObject({
      index: 0,
      name: "🇭🇰 香港 01",
      protocol: "VLESS",
      server: "198.51.100.10",
      port: 443,
      target: "198.51.100.10:443",
      udpOnly: false,
      probeable: true,
    });
    expect(extracted[2]).toMatchObject({
      index: 2,
      name: "🇯🇵 日本 HY2",
      udpOnly: true,
      probeable: false,
    });
    expect(extracted[3]).toMatchObject({
      index: 3,
      name: "内网 SSRF 测试",
      udpOnly: false,
      probeable: false,
    });

    const probeCalls: string[] = [];
    const h = makeHarness(
      {},
      {
        probeTcp: async (hostname, port) => {
          probeCalls.push(`${hostname}:${port}`);
          if (hostname === "198.51.100.10" && port === 443) {
            return { ok: true, latencyMs: 42 };
          }
          return { ok: false, latencyMs: null, error: "连接超时" };
        },
      }
    );

    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: {
        username: "admin",
        email: "admin@ygvpn.example",
        password: "AdminPassword!1",
      },
    });
    const adminLogin = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "admin",
        password: "AdminPassword!1",
        clientType: "web-admin",
      },
    });
    const cookie = (adminLogin.headers.get("Set-Cookie") ?? "").split(";")[0]!;

    const createSub = await h.req("POST", "/api/v1/admin/subscriptions", {
      headers: { Cookie: cookie },
      body: {
        name: "测速测试订阅",
        sourceType: "paste",
        rawYaml: sampleSubYaml,
      },
    });
    expect(createSub.status).toBe(201);
    const subId = String(
      (createSub.json["subscription"] as Record<string, unknown>)["id"]
    );

    // 405 method guard checks
    const badNodesMethod = await h.req(
      "POST",
      `/api/v1/admin/subscriptions/${subId}/nodes`,
      { headers: { Cookie: cookie } }
    );
    expect(badNodesMethod.status).toBe(405);
    const badProbeMethod = await h.req(
      "GET",
      `/api/v1/admin/subscriptions/${subId}/probe`,
      { headers: { Cookie: cookie } }
    );
    expect(badProbeMethod.status).toBe(405);

    // GET /nodes returns parsed sanitized nodes
    const nodesRes = await h.req(
      "GET",
      `/api/v1/admin/subscriptions/${subId}/nodes`,
      { headers: { Cookie: cookie } }
    );
    expect(nodesRes.status).toBe(200);
    expect(nodesRes.json["totalParsed"]).toBe(5);
    expect(nodesRes.json["probeableCount"]).toBe(3);
    expect(nodesRes.json["udpOnlyCount"]).toBe(1);

    // POST /probe deduplicates identical server:port within batch and skips UDP & private IP
    const probeRes = await h.req(
      "POST",
      `/api/v1/admin/subscriptions/${subId}/probe`,
      {
        headers: { Cookie: cookie },
        body: { indices: [0, 1, 2, 3, 4] },
      }
    );
    expect(probeRes.status).toBe(200);
    // Only 2 real TCP probes fired: 198.51.100.10:443 (shared by 0 & 1) and 203.0.113.55:8388 (index 4)
    expect(probeCalls.sort()).toEqual([
      "198.51.100.10:443",
      "203.0.113.55:8388",
    ]);
    const results = probeRes.json["results"] as Array<Record<string, unknown>>;
    expect(results).toHaveLength(5);
    expect(results[0]).toMatchObject({ index: 0, ok: true, skipped: false, latencyMs: 42 });
    expect(results[1]).toMatchObject({ index: 1, ok: true, skipped: false, latencyMs: 42 });
    expect(results[2]).toMatchObject({ index: 2, ok: false, skipped: true, latencyMs: null });
    expect(results[3]).toMatchObject({ index: 3, ok: false, skipped: true, latencyMs: null });
    expect(results[4]).toMatchObject({ index: 4, ok: false, skipped: false, latencyMs: -1 });

    // Batch limit & out-of-range index validation
    const tooManyRes = await h.req(
      "POST",
      `/api/v1/admin/subscriptions/${subId}/probe`,
      {
        headers: { Cookie: cookie },
        body: { indices: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10] },
      }
    );
    expect(tooManyRes.status).toBe(400);

    const outOfRangeRes = await h.req(
      "POST",
      `/api/v1/admin/subscriptions/${subId}/probe`,
      {
        headers: { Cookie: cookie },
        body: { indices: [99] },
      }
    );
    expect(outOfRangeRes.status).toBe(400);
  });

  it("configures global default maxDevices (default 3), supports per-user override and optional bulk apply to existing users", async () => {
    const h = makeHarness();
    await h.req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": h.env.ADMIN_BOOTSTRAP_TOKEN! },
      body: {
        username: "admin",
        email: "admin@ygvpn.example",
        password: "AdminPassword!1",
      },
    });
    const adminLogin = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "admin",
        password: "AdminPassword!1",
        clientType: "web-admin",
      },
    });
    const cookie = (adminLogin.headers.get("Set-Cookie") ?? "").split(";")[0]!;

    // 1. Default setting is 3 and included in bootstrap & /api/v1/admin/settings
    const initSettings = await h.req("GET", "/api/v1/admin/settings", {
      headers: { Cookie: cookie },
    });
    expect(initSettings.status).toBe(200);
    expect(initSettings.json["settings"]).toMatchObject({
      defaultMaxDevices: 3,
      minMaxDevices: 1,
      maxMaxDevices: 50,
    });

    const boot1 = await h.req("GET", "/api/v1/admin/bootstrap", {
      headers: { Cookie: cookie },
    });
    expect(boot1.status).toBe(200);
    expect(boot1.json["settings"]).toMatchObject({ defaultMaxDevices: 3 });

    // 2. Method guard & range validation
    expect(
      (await h.req("POST", "/api/v1/admin/settings", {
        headers: { Cookie: cookie },
        body: { defaultMaxDevices: 5 },
      })).status
    ).toBe(405);
    for (const bad of [0, -1, 51, 2.5, "5"]) {
      expect(
        (await h.req("PATCH", "/api/v1/admin/settings", {
          headers: { Cookie: cookie },
          body: { defaultMaxDevices: bad },
        })).status
      ).toBe(400);
    }

    // Create initial user without maxDevices -> inherits default 3
    const u1Res = await h.req("POST", "/api/v1/admin/accounts", {
      headers: { Cookie: cookie },
      body: {
        username: "quota-u1",
        email: "quota-u1@ygvpn.example",
        password: "UserPass!1",
      },
    });
    expect(u1Res.status).toBe(201);
    expect((u1Res.json["account"] as Record<string, unknown>)["maxDevices"]).toBe(3);

    // 3. Update global default to 5 WITHOUT applying to existing users
    const upd1 = await h.req("PATCH", "/api/v1/admin/settings", {
      headers: { Cookie: cookie },
      body: { defaultMaxDevices: 5, applyToExistingUsers: false },
    });
    expect(upd1.status).toBe(200);
    expect(upd1.json["settings"]).toMatchObject({
      defaultMaxDevices: 5,
      updatedBy: "admin",
    });
    expect(upd1.json["affectedUsers"]).toBe(0);

    // New user without maxDevices inherits updated default 5; explicit override still works
    const u2Res = await h.req("POST", "/api/v1/admin/accounts", {
      headers: { Cookie: cookie },
      body: {
        username: "quota-u2",
        email: "quota-u2@ygvpn.example",
        password: "UserPass!2",
      },
    });
    expect(u2Res.status).toBe(201);
    expect((u2Res.json["account"] as Record<string, unknown>)["maxDevices"]).toBe(5);

    const u3Res = await h.req("POST", "/api/v1/admin/accounts", {
      headers: { Cookie: cookie },
      body: {
        username: "quota-u3",
        email: "quota-u3@ygvpn.example",
        password: "UserPass!3",
        maxDevices: 2,
      },
    });
    expect(u3Res.status).toBe(201);
    expect((u3Res.json["account"] as Record<string, unknown>)["maxDevices"]).toBe(2);

    // Log in u1 on 1 device to verify client sync reflects bulk update later
    const u1Login = await h.req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "quota-u1",
        password: "UserPass!1",
        clientType: "macos",
        deviceFingerprint: "fp-quota-u1-1",
      },
    });
    expect(u1Login.status).toBe(200);
    const u1Token = String(u1Login.json["accessToken"]);
    const syncBefore = await h.req("GET", "/api/v1/client/sync", { token: u1Token });
    expect(syncBefore.status).toBe(200);
    expect((syncBefore.json["user"] as Record<string, unknown>)["maxDevices"]).toBe(3);

    // 4. Update global default to 4 WITH applyToExistingUsers = true
    const upd2 = await h.req("PATCH", "/api/v1/admin/settings", {
      headers: { Cookie: cookie },
      body: { defaultMaxDevices: 4, applyToExistingUsers: true },
    });
    expect(upd2.status).toBe(200);
    expect(upd2.json["settings"]).toMatchObject({ defaultMaxDevices: 4 });
    expect(upd2.json["affectedUsers"]).toBe(3);

    // Bootstrap reflects new setting & all accounts updated to 4
    const boot2 = await h.req("GET", "/api/v1/admin/bootstrap", {
      headers: { Cookie: cookie },
    });
    expect(boot2.status).toBe(200);
    expect(boot2.json["settings"]).toMatchObject({ defaultMaxDevices: 4 });
    const accountsAfter = boot2.json["accounts"] as Array<Record<string, unknown>>;
    expect(accountsAfter.map((a) => a["maxDevices"])).toEqual([4, 4, 4]);

    // Client sync cache invalidated and returns updated maxDevices = 4
    const syncAfter = await h.req("GET", "/api/v1/client/sync", { token: u1Token });
    expect(syncAfter.status).toBe(200);
    expect((syncAfter.json["user"] as Record<string, unknown>)["maxDevices"]).toBe(4);

    // Audit log recorded admin.settings_updated with accurate details
    const auditRes = await h.req("GET", "/api/v1/admin/audit?limit=10", {
      headers: { Cookie: cookie },
    });
    const logs = auditRes.json["logs"] as Array<Record<string, unknown>>;
    const latestSettingLog = logs.find((l) => l["action"] === "admin.settings_updated");
    expect(latestSettingLog).toBeTruthy();
    expect(latestSettingLog?.["detail"]).toMatchObject({
      previousDefaultMaxDevices: 5,
      defaultMaxDevices: 4,
      applyToExistingUsers: true,
      affectedUsers: 3,
    });
  });
});

function agentCallsCount(
  calls: ReadonlyArray<{ method: string }>,
  method: string
): number {
  return calls.filter((c) => c.method === method).length;
}
