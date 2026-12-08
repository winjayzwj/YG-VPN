import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { hashPassword } from "../src/crypto.js";
import type { R2ReleaseBucket, R2ReleaseObject, WorkerEnv } from "../src/types.js";
import { InMemoryControlPlaneDb } from "./mock-db.js";

const BASE_URL = "https://vpn-control.example.com";
const VALID_SHA256 =
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

function makeHarness(githubFetch?: typeof fetch) {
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
    githubFetch,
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

  return { app, db, env, req, advanceMs, bootstrapAndLoginAdmin };
}

const setupAssets = {
  amd64: { size: 10, sha256: "a".repeat(64) },
  arm64: { size: 12, sha256: "b".repeat(64) },
};

function windowsBucket(version?: string) {
  const objects = new Map<string, string>();
  if (version) {
    objects.set(`YG-VPN-Windows-v${version}-release.json`, JSON.stringify({ platform: "windows", version, assets: setupAssets }));
    for (const arch of ["amd64", "arm64"]) objects.set(`YG-VPN-Windows-v${version}-${arch}.zip`, arch);
  }
  const head = async (key: string) => {
    const value = objects.get(key);
    return value === undefined ? null : { key, size: Buffer.byteLength(value) };
  };
  const bucket: R2ReleaseBucket = {
    head,
    async get(key) {
      const info = await head(key);
      return info && { ...info, body: new Response(objects.get(key)).body };
    },
    async put(key, body, options) {
      const text = await new Response(body as ReadableStream<Uint8Array> | string).text();
      if (options?.onlyIf?.get("if-none-match") === "*" && objects.has(key)) return null;
      if (options?.sha256 && createHash("sha256").update(text).digest("hex") !== options.sha256) throw new Error("R2 SHA-256 mismatch");
      objects.set(key, text);
      return head(key);
    },
  };
  return { bucket, objects };
}

describe("Client App Release Push API", () => {
  it("supports publish, cache HIT/invalidation, client sync propagation, recall, and delete", async () => {
    const { db, env, req, advanceMs, bootstrapAndLoginAdmin } = makeHarness();
    env.RELEASES_BUCKET = windowsBucket("2.0.0").bucket;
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

    // The same account and cache must deliver each device's own platform, including after refresh.
    const windowsLogin = await req("POST", "/api/v1/auth/login", {
      body: { identifier: "alice", password: "AlicePassword123!", clientType: "windows", deviceFingerprint: "fp-win-001" },
    });
    expect(windowsLogin.status).toBe(200);
    let winToken = String(windowsLogin.json.accessToken);
    expect((await req("GET", "/api/v1/client/sync", { token: winToken })).json.latestRelease).toBeNull();
    const winPublish = await req("POST", "/api/v1/admin/releases", {
      cookie: adminCookie, body: { platform: "windows", version: "2.0.0", downloadUrl: "https://example.com/setup.msi" },
    });
    expect(winPublish.status).toBe(201);
    const windowsRelease = winPublish.json.release as { platform: string; id: string };
    expect(windowsRelease.platform).toBe("windows");
    const refreshed = await req("POST", "/api/v1/auth/refresh", { body: { refreshToken: windowsLogin.json.refreshToken } });
    expect(refreshed.status).toBe(200);
    winToken = String(refreshed.json.accessToken);
    expect((await req("GET", "/api/v1/client/sync", { token: winToken })).json.latestRelease).toMatchObject({ id: windowsRelease.id });
    expect((await req("GET", "/api/v1/client/sync?platform=macos", { token: winToken })).status).toBe(400);
    expect((await req("GET", "/api/v1/admin/releases", { token: winToken })).status).toBe(403);
    expect((await req("GET", "/api/v1/client/releases?platform=windows")).json.releases).toEqual([expect.objectContaining({ id: windowsRelease.id })]);
    expect((await req("GET", "/api/v1/client/release?platform=macos")).json.latestRelease).toMatchObject({ id: rel1.id });
    expect((await req("PATCH", `/api/v1/admin/releases/${windowsRelease.id}`, {
      cookie: adminCookie, body: { platform: "macos", isActive: false },
    })).status).toBe(400);
    expect((await req("PATCH", `/api/v1/admin/releases/${windowsRelease.id}`, {
      cookie: adminCookie, body: { platform: "windows", isActive: false },
    })).status).toBe(200);
    expect((await req("GET", "/api/v1/client/release?platform=windows")).json.latestRelease).toBeNull();
    expect((await req("GET", "/api/v1/client/release")).json.latestRelease).toMatchObject({ id: rel1.id });

    const winRecordPath = `/api/v1/admin/releases/${windowsRelease.id}`;
    expect((await req("DELETE", `${winRecordPath}?platform=macos`, { cookie: adminCookie })).status).toBe(404);
    expect((await req("DELETE", `${winRecordPath}?platform=windows`, { cookie: adminCookie })).status).toBe(200);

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

  it("selects platform installers from mixed and separate GitHub releases and never falls back for a pinned tag", async () => {
    const asset = (name: string) => ({
      id: 1, name, size: 100, digest: `sha256:${VALID_SHA256}`,
      url: "https://api.github.com/repos/winjayzwj/YG-VPN/releases/assets/1",
      browser_download_url: `https://github.com/winjayzwj/YG-VPN/releases/download/test/${name}`,
    });
    const latest = { tag_name: "v3.0.0", assets: [asset("YG-VPN.app.zip"), asset("setup.exe")] };
    const contents = new Map<string, string>();
    const published = (name: string, bytes: string) => {
      const raw = { ...asset(name), size: Buffer.byteLength(bytes), digest: `sha256:${createHash("sha256").update(bytes).digest("hex")}` };
      raw.url += `/${name}`;
      contents.set(raw.url, bytes);
      return raw;
    };
    const version = "2.0.1";
    const files = ["arm64", "amd64"].flatMap(arch => [
      published(`YG-VPN-Windows-${arch}-Setup.exe`, arch),
      published(`YG-VPN-Windows-v${version}-${arch}.zip`, arch + " zipped"),
    ]);
    const assets = Object.fromEntries(["amd64", "arm64"].map(arch => [arch, {
      size: arch.length, sha256: createHash("sha256").update(arch).digest("hex"),
    }]));
    const manifest = published(`YG-VPN-Windows-v${version}-release.json`, JSON.stringify({ platform: "windows", version, assets }));
    const mixed = { tag_name: "windows-v2.0.1", assets: [...files, manifest, asset("YG-VPN-Windows-debug.msi")] };
    let listCalls = 0;
    const { env, req, bootstrapAndLoginAdmin } = makeHarness(async input => {
      const url = new URL(String(input));
      const bytes = contents.get(url.href);
      if (bytes) return new Response(bytes, { headers: { "Content-Length": String(Buffer.byteLength(bytes)) } });
      if (url.pathname.endsWith("releases")) {
        listCalls++;
        return Response.json([{ ...mixed, draft: true }, mixed, latest]);
      }
      if (url.pathname.endsWith("tags/mac-only")) return Response.json({ ...latest, assets: [asset("YG-VPN.app.zip")] });
      return Response.json(latest);
    });
    const { bucket, objects: mirrored } = windowsBucket();
    env.RELEASES_BUCKET = bucket;
    const cookie = await bootstrapAndLoginAdmin();
    const latestMac = await req("GET", "/api/v1/admin/releases/github-latest", { cookie });
    expect(latestMac.json.github).toMatchObject({ platform: "macos", asset: { name: "YG-VPN.app.zip" } });
    const pinned = await req("POST", "/api/v1/admin/releases/github-publish", {
      cookie, body: { platform: "windows", tagName: "mac-only" },
    });
    expect(pinned.status).toBe(400);
    expect(listCalls).toBe(0);
    for (const [platform, filename] of [["windows", "YG-VPN.app.zip"], ["windows", "image.dmg"], ["macos", "setup.exe"], ["macos", "yg-win64.zip"]]) {
      expect((await req("POST", "/api/v1/admin/releases", {
        cookie, body: { platform, version: "3.0.0", downloadUrl: `https://example.com/${filename}` },
      })).status).toBe(400);
    }
    const staged = await req("POST", "/api/v1/admin/releases/github-publish", {
      cookie, body: { platform: "windows", isActive: false },
    });
    expect(staged.status).toBe(201);
    expect(mirrored.has(manifest.name)).toBe(true);
    expect((await req("GET", "/api/v1/client/release?platform=windows")).json.latestRelease).toBeNull();
    const stagedId = (staged.json.release as { id: string }).id;
    expect((await req("PATCH", `/api/v1/admin/releases/${stagedId}`, { cookie, body: { isActive: true } })).status).toBe(200);
    const pushed = await req("POST", "/api/v1/admin/releases/github-publish", { cookie, body: { platform: "windows" } });
    expect(pushed.status).toBe(201);
    expect(pushed.json.release).toMatchObject({ platform: "windows", version: "2.0.1", build: 1, sha256: assets.amd64!.sha256 });
    expect(pushed.json.github).toMatchObject({ assetName: "YG-VPN-Windows-amd64-Setup.exe", r2Mirrored: true });
    expect(mirrored.get("YG-VPN-Windows-v2.0.1-amd64.zip")).toBe("amd64 zipped");
    expect(mirrored.get("YG-VPN-Windows-v2.0.1-arm64.zip")).toBe("arm64 zipped");
    expect(JSON.parse(mirrored.get(manifest.name)!)).toMatchObject({ version, assets });
    expect(listCalls).toBe(2);
    // Legacy v1.0.12-style tags do not have a separate JSON asset.
    mixed.assets.splice(mixed.assets.indexOf(manifest), 1);
    mirrored.delete(manifest.name);
    expect((await req("POST", "/api/v1/admin/releases/github-publish", { cookie, body: { platform: "windows" } })).status).toBe(201);
    expect(JSON.parse(mirrored.get(manifest.name)!)).toMatchObject({ version, assets });
    const oldPackage = mirrored.get(files[1]!.name)!;
    mirrored.set(files[1]!.name, "x".repeat(oldPackage.length));
    expect((await req("POST", "/api/v1/admin/releases/github-publish", { cookie, body: { platform: "windows" } })).status).toBe(502);
    expect(mirrored.get(files[1]!.name)).toBe("x".repeat(oldPackage.length));
    mirrored.delete(files[1]!.name);
    contents.set(files[1]!.url, "x".repeat(oldPackage.length));
    expect((await req("POST", "/api/v1/admin/releases/github-publish", { cookie, body: { platform: "windows" } })).status).toBe(502);
    mixed.assets.splice(0, 1);
    expect((await req("POST", "/api/v1/admin/releases/github-publish", { cookie, body: { platform: "windows" } })).status).toBe(502);
    expect((await req("GET", "/api/v1/client/release")).json.latestRelease).toBeNull();
  });

  it("keeps the legacy Windows ZIP in sync with force, notes and recall, and fails closed on a wrong manifest", async () => {
    const { app, env, req, bootstrapAndLoginAdmin } = makeHarness();
    const { bucket, objects } = windowsBucket("1.0.12");
    env.RELEASES_BUCKET = bucket;
    const cookie = await bootstrapAndLoginAdmin();
    const path = "/api/v1/client/release/download/YG-VPN-Windows-Channel.zip";
    const channel = async (method = "GET") => app.fetch(new Request(BASE_URL + path, { method }), env);
    async function read() {
      const res = await channel();
      expect(res.status).toBe(200);
      expect(res.headers.get("cache-control")).toBe("no-store");
      expect(res.headers.get("cdn-cache-control")).toBe("no-store");
      expect(res.headers.get("content-type")).toBe("application/zip");
      const zip = Buffer.from(await res.arrayBuffer());
      const head = await channel("HEAD");
      expect(head.headers.get("content-length")).toBe(String(zip.length));
      expect((await head.arrayBuffer()).byteLength).toBe(0);
      // Independent ZIP reader checks directory, entry name and CRC just like installed clients.
      const unpack = spawnSync("python3", ["-c", "import io,sys,zipfile; z=zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())); assert z.namelist()==['release.json']; sys.stdout.buffer.write(z.read('release.json'))"], { input: zip });
      expect(unpack.status, unpack.stderr.toString()).toBe(0);
      return JSON.parse(unpack.stdout.toString());
    }
    expect(await read()).toMatchObject({ version: "0.0.0", forceUpdate: false });
    const release = await req("POST", "/api/v1/admin/releases", { cookie, body: {
      platform: "windows", version: "1.0.12", downloadUrl: "https://example.com/setup.exe", releaseNotes: "说明",
    } });
    expect(release.status).toBe(201);
    const id = (release.json.release as { id: string }).id;
    expect(await read()).toMatchObject({ version: "1.0.12", notes: "说明", forceUpdate: false, assets: setupAssets });
    for (const forceUpdate of [true, false]) {
      expect((await req("PATCH", `/api/v1/admin/releases/${id}`, { cookie, body: { forceUpdate, releaseNotes: "新说明" } })).status).toBe(200);
      expect(await read()).toMatchObject({ version: "1.0.12", notes: "新说明", forceUpdate, assets: setupAssets });
    }
    expect((await req("PATCH", `/api/v1/admin/releases/${id}`, { cookie, body: { version: "1.0.13" } })).status).toBe(409);
    expect(await read()).toMatchObject({ version: "1.0.12" });
    const key = "YG-VPN-Windows-v1.0.12-release.json";
    for (const broken of [
      JSON.stringify({ platform: "windows", version: "1.0.13", assets: setupAssets }),
      JSON.stringify({ platform: "windows", version: "1.0.12", assets: { amd64: setupAssets.amd64 } }),
      "",
    ]) {
      objects.set(key, broken);
      expect((await channel()).status).toBe(503);
    }
    objects.delete(key);
    expect((await channel()).status).toBe(503);
    expect((await req("PATCH", `/api/v1/admin/releases/${id}`, { cookie, body: { isActive: false } })).status).toBe(200);
    expect(await read()).toMatchObject({ version: "0.0.0", forceUpdate: false });
  });

  it("streams release DMG assets from R2 via GET/HEAD and rejects invalid filenames", async () => {
    const payload = new TextEncoder().encode("fake-dmg-binary-content");
    const env: WorkerEnv = {
      YG_TOKEN_SECRET: "yg-test-token-secret-at-least-32-chars!!",
      RELEASES_BUCKET: {
        async head(key: string) {
          if (!["YG-VPN-1.0.3-macOS-arm64.dmg", "YG-Windows.msi", "YG-Windows.exe"].includes(key)) return null;
          return {
            key,
            size: payload.byteLength,
            httpEtag: '"etag-103"',
            httpMetadata: key.endsWith(".dmg") ? { contentType: "application/x-apple-diskimage" } : undefined,
          };
        },
        async get(key: string) {
          if (!["YG-VPN-1.0.3-macOS-arm64.dmg", "YG-Windows.msi", "YG-Windows.exe"].includes(key)) return null;
          return {
            key,
            size: payload.byteLength,
            httpEtag: '"etag-103"',
            httpMetadata: key.endsWith(".dmg") ? { contentType: "application/x-apple-diskimage" } : undefined,
            body: new ReadableStream<Uint8Array>({
              start(controller) {
                controller.enqueue(payload);
                controller.close();
              },
            }),
          };
        },
        async put() {
          return null;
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
    expect(getRes.headers.get("cache-control")).toBe("public, max-age=31536000, immutable");
    expect(await getRes.text()).toBe("fake-dmg-binary-content");

    for (const name of ["YG-Windows.msi", "YG-Windows.exe"]) {
      for (const method of ["GET", "HEAD"]) {
        const winDownload = await app.fetch(new Request(`${BASE_URL}/api/v1/client/release/download/${name}`, { method }), env);
        expect(winDownload.status).toBe(200);
        expect(winDownload.headers.get("content-type")).toBe("application/octet-stream");
        expect(winDownload.headers.get("content-disposition")).toContain(name);
        expect((await winDownload.arrayBuffer()).byteLength).toBe(method === "HEAD" ? 0 : payload.byteLength);
      }
    }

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

  it("auto-fetches latest GitHub release metadata, mirrors DMG to R2 stripping auth on redirect, and one-click publishes", async () => {
    const dmgBytes = new TextEncoder().encode("real-macos-arm64-dmg-payload-v1.0.3");
    const r2Store = new Map<
      string,
      {
        bytes: Uint8Array;
        contentType?: string;
        customMetadata?: Record<string, string>;
      }
    >();

    const bucket: R2ReleaseBucket = {
      async head(key: string): Promise<R2ReleaseObject | null> {
        const item = r2Store.get(key);
        if (!item) return null;
        return {
          key,
          size: item.bytes.byteLength,
          httpEtag: `"etag-${key}"`,
          httpMetadata: { contentType: item.contentType },
          customMetadata: item.customMetadata,
        };
      },
      async get(key: string): Promise<R2ReleaseObject | null> {
        const item = r2Store.get(key);
        if (!item) return null;
        return {
          key,
          size: item.bytes.byteLength,
          httpEtag: `"etag-${key}"`,
          httpMetadata: { contentType: item.contentType },
          customMetadata: item.customMetadata,
          body: new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(item.bytes);
              controller.close();
            },
          }),
        };
      },
      async put(key, value, options): Promise<R2ReleaseObject | null> {
        let bytes: Uint8Array = new Uint8Array(0);
        if (value instanceof ReadableStream) {
          const reader = value.getReader();
          const chunks: Uint8Array[] = [];
          let total = 0;
          while (true) {
            const { done, value: chunk } = await reader.read();
            if (done) break;
            chunks.push(chunk);
            total += chunk.byteLength;
          }
          bytes = new Uint8Array(total);
          let offset = 0;
          for (const c of chunks) {
            bytes.set(c, offset);
            offset += c.byteLength;
          }
        } else if (typeof value === "string") {
          bytes = new TextEncoder().encode(value);
        }
        r2Store.set(key, {
          bytes,
          contentType: options?.httpMetadata?.contentType,
          customMetadata: options?.customMetadata,
        });
        return {
          key,
          size: bytes.byteLength,
          httpMetadata: options?.httpMetadata,
          customMetadata: options?.customMetadata,
        };
      },
    };

    let s3DownloadCount = 0;
    let sawAuthOnS3 = false;
    const digestSha =
      "9c56bf89b8f2923cb5b89556cbef3cb8141bb75f4ade961ac58f0e8c5fbd624e";

    const githubFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const headers = new Headers(init?.headers);
      if (url === "https://api.github.com/repos/winjayzwj/YG-VPN/releases/latest") {
        expect(headers.get("authorization")).toBe("Bearer ghp_test_readonly_token");
        return new Response(
          JSON.stringify({
            tag_name: "v1.0.3",
            name: "YG VPN v1.0.3 (Build 7)",
            body: "## 更新内容\n- 新增订阅与代理组\n- 自动拉取 GitHub 一键发布\n\n### 发版文件\n| 文件 | SHA-256 |\n|---|---|\n| `YG-VPN-macOS-arm64.dmg` | `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa` |",
            draft: false,
            prerelease: false,
            html_url: "https://github.com/winjayzwj/YG-VPN/releases/tag/v1.0.3",
            published_at: "2026-12-07T08:00:00Z",
            assets: [
              {
                id: 9001,
                name: "YG-VPN-macOS-arm64.app.zip",
                size: 31_000_000,
                content_type: "application/zip",
                digest: `sha256:${"b".repeat(64)}`,
                url: "https://api.github.com/repos/winjayzwj/YG-VPN/releases/assets/9001",
                browser_download_url: "https://github.com/winjayzwj/YG-VPN/releases/download/v1.0.3/YG-VPN-macOS-arm64.app.zip",
              },
              {
                id: 9002,
                name: "YG-VPN-macOS-arm64.dmg",
                size: dmgBytes.byteLength,
                content_type: "application/x-apple-diskimage",
                digest: `sha256:${digestSha}`,
                url: "https://api.github.com/repos/winjayzwj/YG-VPN/releases/assets/9002",
                browser_download_url: "https://github.com/winjayzwj/YG-VPN/releases/download/v1.0.3/YG-VPN-macOS-arm64.dmg",
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }

      if (url === "https://api.github.com/repos/winjayzwj/YG-VPN/releases/assets/9002") {
        expect(headers.get("authorization")).toBe("Bearer ghp_test_readonly_token");
        expect(headers.get("accept")).toBe("application/octet-stream");
        return new Response(null, {
          status: 302,
          headers: {
            Location: "https://objects.githubusercontent.com/signed/v1.0.3/YG-VPN-macOS-arm64.dmg?sig=ok",
          },
        });
      }

      if (url === "https://objects.githubusercontent.com/signed/v1.0.3/YG-VPN-macOS-arm64.dmg?sig=ok") {
        s3DownloadCount += 1;
        if (headers.has("authorization")) {
          sawAuthOnS3 = true;
        }
        return new Response(dmgBytes, {
          status: 200,
          headers: {
            "Content-Type": "application/x-apple-diskimage",
            "Content-Length": String(dmgBytes.byteLength),
          },
        });
      }

      return new Response("not found", { status: 404 });
    };

    const db = new InMemoryControlPlaneDb();
    const env: WorkerEnv = {
      YG_TOKEN_SECRET: "yg-test-token-secret-at-least-32-chars!!",
      ADMIN_BOOTSTRAP_TOKEN: "bootstrap-one-time-token-123456",
      GITHUB_REPO: "winjayzwj/YG-VPN",
      GITHUB_TOKEN: "ghp_test_readonly_token",
      RELEASES_BUCKET: bucket,
    };
    const app = createApp({
      createDb: () => db,
      closeDbPerRequest: false,
      githubFetch,
      enableRequestLogs: false,
    });

    const initRes = await app.fetch(
      new Request(`${BASE_URL}/api/v1/admin/bootstrap-init`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Bootstrap-Token": env.ADMIN_BOOTSTRAP_TOKEN!,
        },
        body: JSON.stringify({
          username: "admin",
          email: "admin@example.com",
          password: "AdminPassword123!",
        }),
      }),
      env
    );
    expect(initRes.status).toBe(201);

    const loginRes = await app.fetch(
      new Request(`${BASE_URL}/api/v1/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          identifier: "admin",
          password: "AdminPassword123!",
          clientType: "web-admin",
        }),
      }),
      env
    );
    const adminCookie = (loginRes.headers.get("set-cookie") ?? "").split(";")[0]!;

    // 1. Auto-fetch latest GitHub release config
    const latestRes = await app.fetch(
      new Request(`${BASE_URL}/api/v1/admin/releases/github-latest`, {
        method: "GET",
        headers: { Cookie: adminCookie },
      }),
      env
    );
    expect(latestRes.status).toBe(200);
    const latestJson = (await latestRes.json()) as {
      github: Record<string, unknown>;
    };
    expect(latestJson.github["version"]).toBe("1.0.3");
    expect(latestJson.github["build"]).toBe(7);
    // Must prefer native asset.digest over stale body table hash
    expect(latestJson.github["sha256"]).toBe(digestSha);
    expect(latestJson.github["sha256Source"]).toBe("digest");
    expect(latestJson.github["downloadUrl"]).toBe(
      `${BASE_URL}/api/v1/client/release/download/YG-VPN-v1.0.3-macOS-arm64.dmg`
    );
    expect(String(latestJson.github["releaseNotes"])).toContain("新增订阅与代理组");
    expect(String(latestJson.github["releaseNotes"])).not.toContain("发版文件");
    expect((latestJson.github["asset"] as Record<string, unknown>)["r2Mirrored"]).toBe(false);

    // 2. One-click publish from GitHub (mirrors DMG into R2 + publishes release)
    const pub1Res = await app.fetch(
      new Request(`${BASE_URL}/api/v1/admin/releases/github-publish`, {
        method: "POST",
        headers: { Cookie: adminCookie, "Content-Type": "application/json" },
        body: JSON.stringify({}),
      }),
      env
    );
    expect(pub1Res.status).toBe(201);
    const pub1Json = (await pub1Res.json()) as {
      release: Record<string, unknown>;
      github: Record<string, unknown>;
    };
    expect(pub1Json.release["version"]).toBe("1.0.3");
    expect(pub1Json.release["build"]).toBe(7);
    expect(pub1Json.release["sha256"]).toBe(digestSha);
    expect(pub1Json.release["downloadUrl"]).toBe(
      `${BASE_URL}/api/v1/client/release/download/YG-VPN-v1.0.3-macOS-arm64.dmg`
    );
    expect(pub1Json.github["r2Mirrored"]).toBe(true);
    expect(pub1Json.github["reusedR2Cache"]).toBe(false);
    expect(s3DownloadCount).toBe(1);
    expect(sawAuthOnS3).toBe(false);

    // 3. Client can immediately fetch latest release and download DMG from R2 without GitHub auth
    const clientRelRes = await app.fetch(
      new Request(`${BASE_URL}/api/v1/client/release?platform=macos`, { method: "GET" }),
      env
    );
    expect(clientRelRes.status).toBe(200);
    const clientRelJson = (await clientRelRes.json()) as {
      latestRelease: Record<string, unknown>;
    };
    expect(clientRelJson.latestRelease["version"]).toBe("1.0.3");

    const clientDlRes = await app.fetch(
      new Request(String(clientRelJson.latestRelease["downloadUrl"]), { method: "GET" }),
      env
    );
    expect(clientDlRes.status).toBe(200);
    expect(await clientDlRes.text()).toBe("real-macos-arm64-dmg-payload-v1.0.3");

    // 4. Subsequent publish reuses R2 cache without re-downloading from GitHub
    const pub2Res = await app.fetch(
      new Request(`${BASE_URL}/api/v1/admin/releases/github-publish`, {
        method: "POST",
        headers: { Cookie: adminCookie, "Content-Type": "application/json" },
        body: JSON.stringify({ forceUpdate: true }),
      }),
      env
    );
    expect(pub2Res.status).toBe(201);
    const pub2Json = (await pub2Res.json()) as {
      release: Record<string, unknown>;
      github: Record<string, unknown>;
    };
    expect(pub2Json.release["forceUpdate"]).toBe(true);
    expect(pub2Json.github["reusedR2Cache"]).toBe(true);
    expect(s3DownloadCount).toBe(1);
  });

  it("reports actionable token guidance for private repo 404 without GITHUB_TOKEN and falls back to SHA256SUMS.txt", async () => {
    const db = new InMemoryControlPlaneDb();
    const envNoToken: WorkerEnv = {
      YG_TOKEN_SECRET: "yg-test-token-secret-at-least-32-chars!!",
      ADMIN_BOOTSTRAP_TOKEN: "bootstrap-one-time-token-123456",
      GITHUB_REPO: "winjayzwj/YG-VPN",
    };

    let mode: "private404" | "checksumFallback" = "private404";
    const sumSha =
      "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    const githubFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (mode === "private404") {
        return new Response(JSON.stringify({ message: "Not Found" }), { status: 404 });
      }
      if (url.endsWith("/releases/latest")) {
        return new Response(
          JSON.stringify({
            tag_name: "v1.0.4",
            name: "YG VPN v1.0.4",
            body: "修复稳定性",
            assets: [
              {
                id: 101,
                name: "YG-VPN-macOS-arm64.dmg",
                size: 12345,
                url: "https://api.github.com/repos/winjayzwj/YG-VPN/releases/assets/101",
                browser_download_url: "https://github.com/winjayzwj/YG-VPN/releases/download/v1.0.4/YG-VPN-macOS-arm64.dmg",
              },
              {
                id: 102,
                name: "SHA256SUMS.txt",
                size: 120,
                url: "https://api.github.com/repos/winjayzwj/YG-VPN/releases/assets/102",
                browser_download_url: "https://github.com/winjayzwj/YG-VPN/releases/download/v1.0.4/SHA256SUMS.txt",
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/releases/assets/102")) {
        return new Response(`${sumSha}  YG-VPN-macOS-arm64.dmg\n`, { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };

    const app = createApp({
      createDb: () => db,
      closeDbPerRequest: false,
      githubFetch,
      enableRequestLogs: false,
    });

    await app.fetch(
      new Request(`${BASE_URL}/api/v1/admin/bootstrap-init`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Bootstrap-Token": envNoToken.ADMIN_BOOTSTRAP_TOKEN!,
        },
        body: JSON.stringify({
          username: "admin",
          email: "admin@example.com",
          password: "AdminPassword123!",
        }),
      }),
      envNoToken
    );
    const loginRes = await app.fetch(
      new Request(`${BASE_URL}/api/v1/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          identifier: "admin",
          password: "AdminPassword123!",
          clientType: "web-admin",
        }),
      }),
      envNoToken
    );
    const adminCookie = (loginRes.headers.get("set-cookie") ?? "").split(";")[0]!;

    // 1. Private repo 404 without GITHUB_TOKEN -> 400 with clear secret instruction
    const failRes = await app.fetch(
      new Request(`${BASE_URL}/api/v1/admin/releases/github-latest`, {
        method: "GET",
        headers: { Cookie: adminCookie },
      }),
      envNoToken
    );
    expect(failRes.status).toBe(400);
    const failJson = (await failRes.json()) as { error?: { code?: string; message?: string } };
    expect(failJson.error?.code).toBe("github_token_required");
    expect(String(failJson.error?.message)).toContain("GITHUB_TOKEN");

    // 2. Without asset.digest, falls back to SHA256SUMS.txt
    mode = "checksumFallback";
    const okRes = await app.fetch(
      new Request(`${BASE_URL}/api/v1/admin/releases/github-latest`, {
        method: "GET",
        headers: { Cookie: adminCookie },
      }),
      envNoToken
    );
    expect(okRes.status).toBe(200);
    const okJson = (await okRes.json()) as { github: Record<string, unknown> };
    expect(okJson.github["version"]).toBe("1.0.4");
    expect(okJson.github["sha256"]).toBe(sumSha);
    expect(okJson.github["sha256Source"]).toBe("checksum_file");
    expect(okJson.github["downloadUrl"]).toBe(
      "https://github.com/winjayzwj/YG-VPN/releases/download/v1.0.4/YG-VPN-macOS-arm64.dmg"
    );

    // 3. Unauthenticated caller is rejected with 401
    const unauthRes = await app.fetch(
      new Request(`${BASE_URL}/api/v1/admin/releases/github-publish`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      }),
      envNoToken
    );
    expect(unauthRes.status).toBe(401);
  });

  it("serves sanitized public client release changelog via GET /api/v1/client/releases with caching and invalidation", async () => {
    const { req, advanceMs, bootstrapAndLoginAdmin } = makeHarness();
    const adminCookie = await bootstrapAndLoginAdmin();

    // 1. Empty history returns empty list with MISS -> HIT cache
    const empty1 = await req("GET", "/api/v1/client/releases?platform=macos");
    expect(empty1.status).toBe(200);
    expect(empty1.headers.get("x-yg-cache")).toBe("MISS");
    expect(empty1.json["latestRelease"]).toBeNull();
    expect(empty1.json["releases"]).toEqual([]);

    const empty2 = await req("GET", "/api/v1/client/releases?platform=macos");
    expect(empty2.status).toBe(200);
    expect(empty2.headers.get("x-yg-cache")).toBe("HIT");

    // 2. Publish two releases in sequence
    const pub1 = await req("POST", "/api/v1/admin/releases", {
      cookie: adminCookie,
      body: {
        version: "1.0.6",
        build: 6,
        downloadUrl:
          "https://yg-vpn.juvymark1.workers.dev/api/v1/client/release/download/YG-VPN-1.0.6-macOS-arm64.dmg",
        sha256: VALID_SHA256,
        releaseNotes: "- 统一订阅卡片尺寸",
      },
    });
    expect(pub1.status).toBe(201);

    advanceMs(10_000);
    const pub2 = await req("POST", "/api/v1/admin/releases", {
      cookie: adminCookie,
      body: {
        version: "1.0.7",
        build: 7,
        downloadUrl:
          "https://yg-vpn.juvymark1.workers.dev/api/v1/client/release/download/YG-VPN-1.0.7-macOS-arm64.dmg",
        sha256: VALID_SHA256,
        releaseNotes: "- 移除内置节点配置\n- 新增版本日志",
        forceUpdate: true,
      },
    });
    expect(pub2.status).toBe(201);

    // 3. Public changelog immediately sees both versions (cache invalidated) without exposing publishedBy
    const list1 = await req("GET", "/api/v1/client/releases?platform=macos");
    expect(list1.status).toBe(200);
    expect(list1.headers.get("x-yg-cache")).toBe("MISS");
    const items = list1.json["releases"] as Array<Record<string, unknown>>;
    expect(items).toHaveLength(2);
    expect(items[0]?.["version"]).toBe("1.0.7");
    expect(items[0]?.["isActive"]).toBe(true);
    expect(items[0]?.["forceUpdate"]).toBe(true);
    expect(String(items[0]?.["releaseNotes"])).toContain("新增版本日志");
    expect(items[0]).not.toHaveProperty("publishedBy");
    expect(items[1]?.["version"]).toBe("1.0.6");
    expect(items[1]?.["isActive"]).toBe(false);
    expect(items[1]).not.toHaveProperty("publishedBy");
    expect((list1.json["latestRelease"] as Record<string, unknown>)["version"]).toBe("1.0.7");

    // 4. Reject invalid limit / unsupported platform
    const badLimit = await req("GET", "/api/v1/client/releases?limit=0");
    expect(badLimit.status).toBe(400);
    const badPlatform = await req("GET", "/api/v1/client/releases?platform=linux");
    expect(badPlatform.status).toBe(400);
  });
});
