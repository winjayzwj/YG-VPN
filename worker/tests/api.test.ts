import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import {
  ADMIN_SESSION_PREFIX,
  ADMIN_SESSION_TTL_SEC,
  TokenManager,
  hashPasswordScrypt,
  hashSessionToken,
} from "../src/crypto.js";
import { createNodeAgentClient } from "../src/node-agent.js";
import type { WorkerEnv } from "../src/types.js";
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

function makeHarness(envOverrides: Partial<WorkerEnv> = {}) {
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
    expect(generatedPassword.length).toBe(14);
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
    expect(statsRes.json["totalEntries"]).toBe(4);
    expect(statsRes.json["activeEntries"]).toBe(3);
    expect(statsRes.json["expiredEntries"]).toBe(1);
    const nsStats = statsRes.json["namespaces"] as Array<Record<string, unknown>>;
    expect(nsStats.map((n) => n["namespace"])).toEqual([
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
});

function agentCallsCount(
  calls: ReadonlyArray<{ method: string }>,
  method: string
): number {
  return calls.filter((c) => c.method === method).length;
}
