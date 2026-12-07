import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { hashPassword } from "../src/crypto.js";
import type { WorkerEnv } from "../src/types.js";
import { InMemoryControlPlaneDb } from "./mock-db.js";

const BASE_URL = "https://vpn-control.example.com";
const VALID_SHA256 =
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

function makeHarness() {
  let nowMs = Date.parse("2026-12-07T04:00:00Z");
  const now = () => new Date(nowMs);
  const advanceMs = (delta: number) => {
    nowMs += delta;
  };
  const db = new InMemoryControlPlaneDb(now);
  const env: WorkerEnv = {
    YG_TOKEN_SECRET: "yg-test-token-secret-at-least-32-chars!!",
    ADMIN_BOOTSTRAP_TOKEN: "bootstrap-one-time-token-123456",
  };
  const app = createApp({
    createDb: () => db,
    closeDbPerRequest: false,
    now,
    enableRequestLogs: false,
  });

  async function req(
    method: string,
    path: string,
    opts?: {
      token?: string;
      cookie?: string;
      headers?: Record<string, string>;
      body?: unknown;
    }
  ): Promise<{
    status: number;
    json: Record<string, unknown>;
    headers: Headers;
  }> {
    const headers: Record<string, string> = { ...(opts?.headers ?? {}) };
    if (opts?.token) {
      headers["Authorization"] = `Bearer ${opts.token}`;
    }
    if (opts?.cookie) {
      headers["Cookie"] = opts.cookie;
    }
    let body: string | undefined;
    if (opts?.body !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(opts.body);
    }
    const res = await app.fetch(
      new Request(`${BASE_URL}${path}`, { method, headers, body }),
      env
    );
    const json = (await res.json()) as Record<string, unknown>;
    return { status: res.status, json, headers: res.headers };
  }

  async function bootstrapAndLoginAdmin(): Promise<string> {
    const initRes = await req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": env.ADMIN_BOOTSTRAP_TOKEN! },
      body: {
        username: "admin",
        email: "admin@example.com",
        password: "AdminPassword123!",
      },
    });
    expect(initRes.status).toBe(201);

    const loginRes = await req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "admin",
        password: "AdminPassword123!",
        clientType: "web-admin",
      },
    });
    expect(loginRes.status).toBe(200);
    const setCookie = loginRes.headers.get("set-cookie") ?? "";
    const cookie = setCookie.split(";")[0] ?? "";
    expect(cookie).toContain("yg_vpn_admin_session=");
    return cookie;
  }

  return { db, req, advanceMs, bootstrapAndLoginAdmin };
}

describe("Client App Release Push API", () => {
  it("supports publish, cache HIT/invalidation, client sync propagation, recall, and delete", async () => {
    const { db, req, advanceMs, bootstrapAndLoginAdmin } = makeHarness();
    const adminCookie = await bootstrapAndLoginAdmin();

    // 1. Public endpoint returns null when no release is pushed yet
    const empty1 = await req("GET", "/api/v1/client/release");
    expect(empty1.status).toBe(200);
    expect(empty1.json["latestRelease"]).toBeNull();
    expect(empty1.headers.get("x-yg-cache")).toBe("MISS");

    const empty2 = await req("GET", "/api/v1/client/release");
    expect(empty2.status).toBe(200);
    expect(empty2.headers.get("x-yg-cache")).toBe("HIT");

    // 2. Reject invalid version / non-HTTPS downloadUrl / invalid sha256
    const badVer = await req("POST", "/api/v1/admin/releases", {
      cookie: adminCookie,
      body: {
        version: "latest",
        downloadUrl: "https://github.com/winjayzwj/YG-VPN/releases/download/v1.0.3/YG-VPN.dmg",
      },
    });
    expect(badVer.status).toBe(400);

    const badUrl = await req("POST", "/api/v1/admin/releases", {
      cookie: adminCookie,
      body: {
        version: "1.0.3",
        downloadUrl: "http://insecure.example.com/YG-VPN.dmg",
      },
    });
    expect(badUrl.status).toBe(400);

    const badSha = await req("POST", "/api/v1/admin/releases", {
      cookie: adminCookie,
      body: {
        version: "1.0.3",
        downloadUrl: "https://github.com/winjayzwj/YG-VPN/releases/download/v1.0.3/YG-VPN.dmg",
        sha256: "not-hex",
      },
    });
    expect(badSha.status).toBe(400);

    // 3. Publish v1.0.3
    const pub1 = await req("POST", "/api/v1/admin/releases", {
      cookie: adminCookie,
      body: {
        version: "v1.0.3",
        build: 3,
        downloadUrl:
          "https://github.com/winjayzwj/YG-VPN/releases/download/v1.0.3/YG-VPN-macOS-arm64.dmg",
        sha256: VALID_SHA256.toUpperCase(),
        releaseNotes: "- 修复断开系统代理恢复\n- 支持节点分组",
        forceUpdate: false,
      },
    });
    expect(pub1.status).toBe(201);
    const rel1 = pub1.json["release"] as Record<string, unknown>;
    expect(rel1["version"]).toBe("1.0.3");
    expect(rel1["build"]).toBe(3);
    expect(rel1["sha256"]).toBe(VALID_SHA256);
    expect(rel1["isActive"]).toBe(true);

    // Cache invalidated immediately -> MISS with v1.0.3
    const fetched = await req("GET", "/api/v1/client/release");
    expect(fetched.status).toBe(200);
    expect(fetched.headers.get("x-yg-cache")).toBe("MISS");
    expect((fetched.json["latestRelease"] as Record<string, unknown>)["version"]).toBe("1.0.3");

    // 4. Seed a user, log in via macOS client, and verify /api/v1/client/sync embeds latestRelease
    const aliceHash = await hashPassword("AlicePassword123!");
    db.state.users.push({
      id: "11111111-1111-4111-8111-111111111111",
      username: "alice",
      email: "alice@example.com",
      role: "member",
      is_admin: false,
      status: "active",
      password_hash: aliceHash,
      max_devices: 3,
      expires_at: null,
      sync_version: 1,
      failed_login_attempts: 0,
      locked_until: null,
      avatar_id: "",
      created_at: "2026-12-07T04:00:00Z",
      updated_at: "2026-12-07T04:00:00Z",
    });

    const clientLogin = await req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "alice",
        password: "AlicePassword123!",
        clientType: "macos",
        deviceFingerprint: "fp-mac-001",
        deviceName: "Alice MacBook",
        osVersion: "macOS 15.2",
      },
    });
    expect(clientLogin.status).toBe(200);
    const accessToken = String(clientLogin.json["accessToken"]);

    const syncRes = await req("GET", "/api/v1/client/sync", {
      token: accessToken,
    });
    expect(syncRes.status).toBe(200);
    expect((syncRes.json["latestRelease"] as Record<string, unknown>)["version"]).toBe("1.0.3");

    // 5. Publish v1.0.4 automatically deactivates v1.0.3
    advanceMs(5_000);
    const pub2 = await req("POST", "/api/v1/admin/releases", {
      cookie: adminCookie,
      body: {
        version: "1.0.4",
        build: 4,
        downloadUrl:
          "https://github.com/winjayzwj/YG-VPN/releases/download/v1.0.4/YG-VPN-macOS-arm64.dmg",
        sha256: VALID_SHA256,
        releaseNotes: "安全更新",
        forceUpdate: true,
      },
    });
    expect(pub2.status).toBe(201);
    const rel2Id = String((pub2.json["release"] as Record<string, unknown>)["id"]);

    const listRes = await req("GET", "/api/v1/admin/releases", {
      cookie: adminCookie,
    });
    expect(listRes.status).toBe(200);
    const releases = listRes.json["releases"] as Array<Record<string, unknown>>;
    expect(releases).toHaveLength(2);
    expect(releases.filter((r) => r["isActive"])).toHaveLength(1);
    expect((listRes.json["latestRelease"] as Record<string, unknown>)["version"]).toBe("1.0.4");

    // 6. Recall v1.0.4 -> clients see latestRelease = null immediately
    const recallRes = await req("PATCH", `/api/v1/admin/releases/${rel2Id}`, {
      cookie: adminCookie,
      body: { isActive: false },
    });
    expect(recallRes.status).toBe(200);
    expect((recallRes.json["release"] as Record<string, unknown>)["isActive"]).toBe(false);

    const afterRecall = await req("GET", "/api/v1/client/release");
    expect(afterRecall.status).toBe(200);
    expect(afterRecall.json["latestRelease"]).toBeNull();

    // 7. Delete historical release
    const delRes = await req("DELETE", `/api/v1/admin/releases/${rel2Id}`, {
      cookie: adminCookie,
    });
    expect(delRes.status).toBe(200);
  });

  it("streams release DMG assets from R2 via GET/HEAD and rejects invalid filenames", async () => {
    const payload = new TextEncoder().encode("fake-dmg-binary-content");
    const env: WorkerEnv = {
      YG_TOKEN_SECRET: "yg-test-token-secret-at-least-32-chars!!",
      RELEASES_BUCKET: {
        async head(key: string) {
          if (key !== "YG-VPN-1.0.3-macOS-arm64.dmg") return null;
          return {
            key,
            size: payload.byteLength,
            httpEtag: '"etag-103"',
            httpMetadata: { contentType: "application/x-apple-diskimage" },
          };
        },
        async get(key: string) {
          if (key !== "YG-VPN-1.0.3-macOS-arm64.dmg") return null;
          return {
            key,
            size: payload.byteLength,
            httpEtag: '"etag-103"',
            httpMetadata: { contentType: "application/x-apple-diskimage" },
            body: new ReadableStream<Uint8Array>({
              start(controller) {
                controller.enqueue(payload);
                controller.close();
              },
            }),
          };
        },
      },
    };
    const db = new InMemoryControlPlaneDb();
    const app = createApp({
      createDb: () => db,
      closeDbPerRequest: false,
      enableRequestLogs: false,
    });

    const headRes = await app.fetch(
      new Request(
        `${BASE_URL}/api/v1/client/release/download/YG-VPN-1.0.3-macOS-arm64.dmg`,
        { method: "HEAD" }
      ),
      env
    );
    expect(headRes.status).toBe(200);
    expect(headRes.headers.get("content-type")).toBe("application/x-apple-diskimage");
    expect(headRes.headers.get("content-length")).toBe(String(payload.byteLength));
    expect(headRes.headers.get("etag")).toBe('"etag-103"');

    const getRes = await app.fetch(
      new Request(
        `${BASE_URL}/api/v1/client/release/download/YG-VPN-1.0.3-macOS-arm64.dmg`,
        { method: "GET" }
      ),
      env
    );
    expect(getRes.status).toBe(200);
    expect(await getRes.text()).toBe("fake-dmg-binary-content");

    const missingRes = await app.fetch(
      new Request(
        `${BASE_URL}/api/v1/client/release/download/YG-VPN-9.9.9-macOS-arm64.dmg`,
        { method: "GET" }
      ),
      env
    );
    expect(missingRes.status).toBe(404);

    const badNameRes = await app.fetch(
      new Request(
        `${BASE_URL}/api/v1/client/release/download/secret.txt`,
        { method: "GET" }
      ),
      env
    );
    expect(badNameRes.status).toBe(400);

    const badMethodRes = await app.fetch(
      new Request(
        `${BASE_URL}/api/v1/client/release/download/YG-VPN-1.0.3-macOS-arm64.dmg`,
        { method: "POST" }
      ),
      env
    );
    expect(badMethodRes.status).toBe(405);
  });
});
