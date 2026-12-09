/**
 * Property-Based Regression Test Suite for YG VPN Control Plane (Worker)
 *
 * Maps every historical bug fix across the git history into randomized
 * algebraic / safety / isolation invariants with deterministic PRNG seeds.
 */
import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import {
  TokenManager,
  decodeBase64Url,
  decodeRawStdBase64,
  encodeBase64Url,
  encodeRawStdBase64,
  generateRandomPassword,
  hashPassword,
  verifyPassword,
} from "../src/crypto.js";
import {
  DEFAULT_MAX_DEVICES,
  MAX_MAX_DEVICES,
  MIN_MAX_DEVICES,
  allocateTunnelIP,
  currentPeriodMonth,
  isValidAvatarId,
  makeNodeTrafficSummary,
  makeTrafficTotals,
} from "../src/db.js";
import {
  buildMirroredAssetFilename,
  normalizeReleaseSha256,
  normalizeReleaseVersion,
  validateReleaseDownloadUrl,
} from "../src/handlers/releases.js";
import {
  parseClashSubscriptionYaml,
  parseSubscriptionUserinfo,
  validateSubscriptionId,
  validateSubscriptionUrl,
} from "../src/handlers/subscriptions.js";
import {
  isBlockedIPv4Octets,
  isBlockedIPv6Groups,
  parseIPv4Octets,
  parseIPv6Groups,
  validatePublicHost,
  validatePublicHttpUrl,
} from "../src/net-guard.js";
import type { AppReleasePlatform, NodeRow, R2ReleaseBucket, R2ReleaseObject, WorkerEnv } from "../src/types.js";
import { probeNodeLatency, type TcpProbeResult } from "../src/node-probe.js";
import {
  cleanProtocols,
  dedupeStrings,
  isValidEmail,
  normalizeRegionCode,
  parseOptionalTime,
  parseReleasePlatform,
  slugifyNodeId,
  validateExtraProxiesYAML,
  validateNodeId,
  validateRelayConfig,
  validateWireGuardConfig,
} from "../src/validation.js";
import { InMemoryControlPlaneDb } from "./mock-db.js";

// Deterministic PRNG (Mulberry32) so any counterexample is 100% reproducible.
class Rng {
  private state: number;
  constructor(seed: number) {
    this.state = seed >>> 0;
  }
  next(): number {
    let t = (this.state += 0x6d2b79f5);
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }
  int(min: number, max: number): number {
    return min + Math.floor(this.next() * (max - min + 1));
  }
  bool(p = 0.5): boolean {
    return this.next() < p;
  }
  pick<T>(arr: readonly T[]): T {
    return arr[this.int(0, arr.length - 1)]!;
  }
  bytes(len: number): Uint8Array {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) out[i] = this.int(0, 255);
    return out;
  }
  stringFrom(alphabet: string, minLen: number, maxLen: number): string {
    const len = this.int(minLen, maxLen);
    let s = "";
    for (let i = 0; i < len; i++) {
      s += alphabet[this.int(0, alphabet.length - 1)];
    }
    return s;
  }
}

const VALID_SHA256 =
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

function makeInMemoryR2(files: Record<string, Uint8Array>): R2ReleaseBucket {
  const store = new Map<string, Uint8Array>(Object.entries(files));
  const toObj = (key: string, data: Uint8Array): R2ReleaseObject => ({
    key,
    size: data.byteLength,
    etag: `"etag-${key}"`,
    httpEtag: `"etag-${key}"`,
    httpMetadata: { contentType: "application/octet-stream" },
    body: new ReadableStream({
      start(controller) {
        controller.enqueue(data);
        controller.close();
      },
    }),
  });
  return {
    async head(key: string) {
      const data = store.get(key);
      return data ? toObj(key, data) : null;
    },
    async get(key: string) {
      const data = store.get(key);
      return data ? toObj(key, data) : null;
    },
    async put(key: string, value: ReadableStream | ArrayBuffer | ArrayBufferView | string) {
      let buf: Uint8Array;
      if (typeof value === "string") {
        buf = new TextEncoder().encode(value);
      } else if (value instanceof ArrayBuffer) {
        buf = new Uint8Array(value);
      } else if (ArrayBuffer.isView(value)) {
        buf = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
      } else {
        const reader = value.getReader();
        const chunks: Uint8Array[] = [];
        let total = 0;
        while (true) {
          const { done, value: chunk } = await reader.read();
          if (done) break;
          chunks.push(chunk);
          total += chunk.byteLength;
        }
        buf = new Uint8Array(total);
        let offset = 0;
        for (const c of chunks) {
          buf.set(c, offset);
          offset += c.byteLength;
        }
      }
      store.set(key, buf);
      return toObj(key, buf);
    },
  };
}

describe("Property Tests: Historical Bug Regressions (Worker Control Plane)", () => {
  // Commit d431f33 + af0120b: platform-checked release delete & macOS/Windows isolation
  it("[Prop d431f33/af0120b] deleting a release with mismatched ?platform never deletes the record, while matching platform deletes only that record", async () => {
    const rng = new Rng(0xd431f33);
    const nowMs = Date.parse("2026-12-08T12:00:00Z");
    const db = new InMemoryControlPlaneDb(() => new Date(nowMs));
    const r2 = makeInMemoryR2({});
    const env: WorkerEnv = {
      YG_TOKEN_SECRET: "prop-test-token-secret-at-least-32-chars!!",
      ADMIN_BOOTSTRAP_TOKEN: "bootstrap-prop-token-123456",
      RELEASES_BUCKET: r2,
    };
    const app = createApp({
      createDb: () => db,
      closeDbPerRequest: false,
      now: () => new Date(nowMs),
      enableRequestLogs: false,
    });

    const req = async (method: string, path: string, cookie?: string, body?: unknown, headersExtra?: Record<string, string>) => {
      const headers: Record<string, string> = { ...(headersExtra ?? {}) };
      if (cookie) headers["Cookie"] = cookie;
      let payload: string | undefined;
      if (body !== undefined) {
        headers["Content-Type"] = "application/json";
        payload = JSON.stringify(body);
      }
      const res = await app.fetch(new Request(`https://vpn.example.com${path}`, { method, headers, body: payload }), env);
      return { status: res.status, json: (await res.json()) as Record<string, unknown>, headers: res.headers };
    };

    await req("POST", "/api/v1/admin/bootstrap-init", undefined, {
      username: "admin",
      email: "admin@example.com",
      password: "AdminPassword123!",
    }, { "X-Bootstrap-Token": env.ADMIN_BOOTSTRAP_TOKEN! });

    const login = await req("POST", "/api/v1/auth/login", undefined, {
      identifier: "admin",
      password: "AdminPassword123!",
      clientType: "web-admin",
    });
    const cookie = (login.headers.get("set-cookie") ?? "").split(";")[0]!;

    const platforms: AppReleasePlatform[] = ["macos", "windows"];
    for (let trial = 0; trial < 20; trial++) {
      const targetPlatform = rng.pick(platforms);
      const otherPlatform: AppReleasePlatform = targetPlatform === "macos" ? "windows" : "macos";
      const ver = `2.${trial}.${rng.int(0, 9)}`;
      const ext = targetPlatform === "macos" ? "dmg" : "exe";
      if (targetPlatform === "windows") {
        await r2.put(`YG-VPN-Windows-v${ver}-amd64.zip`, new Uint8Array([1, 2, 3, 4]));
        await r2.put(`YG-VPN-Windows-v${ver}-arm64.zip`, new Uint8Array([5, 6, 7, 8]));
        await r2.put(
          `YG-VPN-Windows-v${ver}-release.json`,
          JSON.stringify({
            platform: "windows",
            version: ver,
            assets: {
              amd64: { size: 4, sha256: VALID_SHA256 },
              arm64: { size: 4, sha256: VALID_SHA256 },
            },
          })
        );
      }
      const pub = await req("POST", "/api/v1/admin/releases", cookie, {
        platform: targetPlatform,
        version: ver,
        build: 100 + trial,
        downloadUrl: `https://releases.example.com/YG-VPN-${ver}.${ext}`,
        sha256: VALID_SHA256,
        releaseNotes: `Trial ${trial}`,
        isActive: true,
      });
      expect(pub.status).toBe(201);
      const relId = (pub.json["release"] as { id: string }).id;

      // Invariant 1: Public client query for otherPlatform never returns targetPlatform's version
      const otherLatest = await req("GET", `/api/v1/client/release?platform=${otherPlatform}`);
      const otherRel = otherLatest.json["latestRelease"] as { platform?: string; id?: string } | null;
      if (otherRel) {
        expect(otherRel.platform).toBe(otherPlatform);
        expect(otherRel.id).not.toBe(relId);
      }

      // Invariant 2: DELETE with mismatched platform MUST return 404 and keep record intact
      const wrongDel = await req("DELETE", `/api/v1/admin/releases/${relId}?platform=${otherPlatform}`, cookie);
      expect(wrongDel.status).toBe(404);

      const stillThere = await req("GET", `/api/v1/admin/releases?platform=${targetPlatform}`, cookie);
      const ids = ((stillThere.json["releases"] as Array<{ id: string }>) ?? []).map((r) => r.id);
      expect(ids).toContain(relId);

      // Invariant 3: DELETE with invalid platform query string MUST return 400
      const invalidDel = await req("DELETE", `/api/v1/admin/releases/${relId}?platform=linux`, cookie);
      expect(invalidDel.status).toBe(400);

      // Invariant 4: DELETE with matching platform deletes the record cleanly
      const rightDel = await req("DELETE", `/api/v1/admin/releases/${relId}?platform=${targetPlatform}`, cookie);
      expect(rightDel.status).toBe(200);
    }
  });

  // Commit afc2b4a: mutable *-Channel.zip assets MUST NEVER be cached; versioned installers MUST be immutable
  it("[Prop afc2b4a] R2 release download enforces no-store on any *-Channel.zip variant and immutable on versioned assets", async () => {
    const rng = new Rng(0xafc2b4a);
    const files: Record<string, Uint8Array> = {};
    const channelNames: string[] = [];
    const immutableNames: string[] = [];

    const channelCasings = ["Channel.zip", "channel.zip", "CHANNEL.zip", "ChAnNeL.zip"];
    for (let i = 0; i < 30; i++) {
      const head = rng.stringFrom("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 1, 2);
      const tail = rng.stringFrom("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-", 1, 14);
      const prefix = `${head}${tail}`;
      const cname = `${prefix}-${rng.pick(channelCasings)}`;
      files[cname] = new Uint8Array([1, 2, 3, i]);
      channelNames.push(cname);

      const ver = `${rng.int(1, 9)}.${rng.int(0, 20)}.${rng.int(0, 50)}`;
      const ext = rng.pick([".dmg", ".exe", ".msi", ".zip"]);
      const iname = `YG-VPN-${ver}-build${i}${ext}`;
      files[iname] = new Uint8Array([4, 5, 6, i]);
      immutableNames.push(iname);
    }

    const r2 = makeInMemoryR2(files);
    const db = new InMemoryControlPlaneDb();
    const env: WorkerEnv = {
      YG_TOKEN_SECRET: "prop-test-token-secret-at-least-32-chars!!",
      RELEASES_BUCKET: r2,
    };
    const app = createApp({
      createDb: () => db,
      closeDbPerRequest: false,
      enableRequestLogs: false,
    });

    for (const name of channelNames) {
      const res = await app.fetch(
        new Request(`https://vpn.example.com/api/v1/client/release/download/${encodeURIComponent(name)}`, {
          method: rng.bool() ? "GET" : "HEAD",
        }),
        env
      );
      expect(res.status).toBe(200);
      expect(res.headers.get("cache-control")).toBe("no-store");
      expect(res.headers.get("cdn-cache-control")).toBe("no-store");
    }

    for (const name of immutableNames) {
      const res = await app.fetch(
        new Request(`https://vpn.example.com/api/v1/client/release/download/${encodeURIComponent(name)}`, {
          method: rng.bool() ? "GET" : "HEAD",
        }),
        env
      );
      expect(res.status).toBe(200);
      expect(res.headers.get("cache-control")).toBe("public, max-age=31536000, immutable");
    }

    // Path traversal / invalid filenames MUST always be rejected with 400
    const badNames = ["../secret.dmg", "..", ".hidden.dmg", "a/b.dmg", "bad name.dmg", "foo.sh", "bar.txt", "a..b.dmg"];
    for (const bad of badNames) {
      const res = await app.fetch(
        new Request(`https://vpn.example.com/api/v1/client/release/download/${encodeURIComponent(bad)}`),
        env
      );
      expect([400, 404]).toContain(res.status);
    }
  });

  // Commit af0120b: platform URL / filename / version normalization properties
  it("[Prop af0120b] release platform parser, version normalizer, and cross-platform URL guard maintain strict separation", () => {
    const rng = new Rng(0xaf0120b);

    for (let i = 0; i < 300; i++) {
      const maj = rng.int(0, 99);
      const min = rng.int(0, 99);
      const pat = rng.int(0, 99);
      const prefix = rng.pick(["", "v", "V", "  v", "  "]);
      const suffix = rng.pick(["", "-beta.1", "-rc1", "  "]);
      const raw = `${prefix}${maj}.${min}.${pat}${suffix}`;
      const norm = normalizeReleaseVersion(raw);
      expect(norm).not.toBeNull();
      expect(norm!.startsWith("v") || norm!.startsWith("V")).toBe(false);
      expect(norm).toBe(`${maj}.${min}.${pat}${suffix.trim()}`);

      // Cross-platform download URL guard: macOS MUST reject .exe/.msi, Windows MUST reject .dmg/.pkg
      const macWithWinUrl = `https://cdn.example.com/releases/YG-${norm}.${rng.pick(["exe", "msi"])}`;
      expect(validateReleaseDownloadUrl(macWithWinUrl, "macos")).toBeNull();

      const winWithMacUrl = `https://cdn.example.com/releases/YG-${norm}.${rng.pick(["dmg", "pkg"])}`;
      expect(validateReleaseDownloadUrl(winWithMacUrl, "windows")).toBeNull();

      // Non-http(s) protocols MUST always be rejected (XSS / javascript: guard)
      const badProto = `${rng.pick(["javascript:", "data:", "file://", "ftp://"])}alert(1)`;
      expect(validateReleaseDownloadUrl(badProto, rng.pick(["macos", "windows"]))).toBeNull();

      // Mirrored R2 filename MUST never contain path separators or traversal
      const plat = rng.pick(["macos", "windows"] as const);
      const assetName = plat === "macos" ? `YG-VPN-${norm}.dmg` : `YG-VPN-${norm}-Setup.exe`;
      const fname = buildMirroredAssetFilename(assetName, norm!, plat);
      expect(fname).not.toContain("/");
      expect(fname).not.toContain("..");
      expect(fname).toMatch(/^[A-Za-z0-9._-]+$/);
    }

    // parseReleasePlatform only accepts macos/windows (case-insensitive)
    for (let i = 0; i < 200; i++) {
      const s = rng.stringFrom("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ -_", 0, 12);
      const parsed = parseReleasePlatform(s);
      const lower = s.trim().toLowerCase();
      if (lower === "macos" || lower === "windows") {
        expect(parsed).toBe(lower);
      } else {
        expect(parsed).toBeNull();
      }
    }

    // normalizeReleaseSha256 accepts only 64 hex chars (or empty)
    for (let i = 0; i < 200; i++) {
      const hex = rng.stringFrom("0123456789abcdefABCDEF", 64, 64);
      const norm = normalizeReleaseSha256(`  ${hex}  `);
      expect(norm).toBe(hex.toLowerCase());
      expect(normalizeReleaseSha256(hex.slice(0, 63))).toBeNull();
      expect(normalizeReleaseSha256(`${hex.slice(0, 63)}g`)).toBeNull();
    }
  });

  // Commit b6317f2 + 18e6047: Avatar ID whitelist invariant
  it("[Prop b6317f2] isValidAvatarId accepts strictly empty string or A01..A30 across 500 random inputs", () => {
    const rng = new Rng(0xb6317f2);
    const validSet = new Set<string>([""]);
    for (let n = 1; n <= 30; n++) {
      validSet.add(`A${String(n).padStart(2, "0")}`);
    }
    for (const v of validSet) {
      expect(isValidAvatarId(v)).toBe(true);
    }
    for (let i = 0; i < 500; i++) {
      const candidate = rng.bool(0.3)
        ? `${rng.pick(["A", "a", "B", ""])}${rng.int(-5, 99)}${rng.pick(["", ".jpg", "/../x"])}`
        : rng.stringFrom("Aa0123456789./_- ", 0, 10);
      expect(isValidAvatarId(candidate)).toBe(validSet.has(candidate));
    }
  });

  // Commit api.test.ts SSRF & IPv6 transition/reserved prefix guards
  it("[Prop SSRF-IPv6/v4] blocks 100% of private/reserved IPv4, IPv6 transition prefixes, and local/single-label domains", () => {
    const rng = new Rng(0x55af0001);

    // 1. All private/reserved IPv4 blocks
    for (let i = 0; i < 400; i++) {
      const kind = rng.int(0, 7);
      let oct: [number, number, number, number];
      switch (kind) {
        case 0: oct = [0, rng.int(0, 255), rng.int(0, 255), rng.int(0, 255)]; break;
        case 1: oct = [10, rng.int(0, 255), rng.int(0, 255), rng.int(0, 255)]; break;
        case 2: oct = [100, rng.int(64, 127), rng.int(0, 255), rng.int(0, 255)]; break;
        case 3: oct = [127, rng.int(0, 255), rng.int(0, 255), rng.int(0, 255)]; break;
        case 4: oct = [169, 254, rng.int(0, 255), rng.int(0, 255)]; break;
        case 5: oct = [172, rng.int(16, 31), rng.int(0, 255), rng.int(0, 255)]; break;
        case 6: oct = [192, 168, rng.int(0, 255), rng.int(0, 255)]; break;
        default: oct = [rng.int(224, 255), rng.int(0, 255), rng.int(0, 255), rng.int(0, 255)]; break;
      }
      expect(isBlockedIPv4Octets(...oct)).toBe(true);
      const ipStr = oct.join(".");
      expect(validatePublicHost(ipStr).ok).toBe(false);
      expect(validatePublicHttpUrl(`https://${ipStr}/sub.yaml`).ok).toBe(false);
    }

    // 2. All blocked IPv6 transition/reserved prefixes (RFC 2765, 6052, 8215, 6666, Teredo, 6to4, ULA, LL, Multicast)
    for (let i = 0; i < 400; i++) {
      const h = () => rng.int(0, 0xffff).toString(16);
      const v4tail = `${rng.int(0, 255)}.${rng.int(0, 255)}.${rng.int(0, 255)}.${rng.int(0, 255)}`;
      const samples = [
        `::${v4tail}`,
        `::ffff:${v4tail}`,
        `::ffff:0:${v4tail}`,
        `64:ff9b::${v4tail}`,
        `64:ff9b:1:${h()}:${h()}:${h()}:${h()}:${h()}`,
        `100::${h()}:${h()}:${h()}:${h()}`,
        `2001:0:${h()}:${h()}:${h()}:${h()}:${h()}:${h()}`,
        `2002:${h()}:${h()}:${h()}:${h()}:${h()}:${h()}:${h()}`,
        `${(0xfc00 | rng.int(0, 0x01ff)).toString(16)}::${h()}`,
        `${(0xfe80 | rng.int(0, 0x003f)).toString(16)}::${h()}`,
        `${(0xfec0 | rng.int(0, 0x003f)).toString(16)}::${h()}`,
        `${(0xff00 | rng.int(0, 0x00ff)).toString(16)}::${h()}`,
      ];
      const addr = rng.pick(samples);
      const groups = parseIPv6Groups(addr);
      expect(groups).not.toBeNull();
      expect(isBlockedIPv6Groups(groups!)).toBe(true);
      expect(validatePublicHost(`[${addr}]`).ok).toBe(false);
      expect(validateSubscriptionUrl(`https://[${addr}]/sub`).ok).toBe(false);
    }

    // 3. Single-label and reserved local suffixes MUST always be blocked
    const localSuffixes = ["localhost", "local", "internal", "home.arpa"];
    for (let i = 0; i < 200; i++) {
      const label = rng.stringFrom("abcdefghijklmnopqrstuvwxyz0123456789", 1, 12);
      expect(validatePublicHost(label).ok).toBe(false);
      const suffix = rng.pick(localSuffixes);
      expect(validatePublicHost(`${label}.${suffix}`).ok).toBe(false);
      expect(validatePublicHost(`${label}.${suffix}.`).ok).toBe(false);
    }
  });

  // Commit 64bae33 + api.test.ts: Clash YAML parser edge cases (quoted #, trailing commas, empty shells, >4MB)
  it("[Prop 64bae33] Clash YAML parser preserves exact proxy/group/rule counts with quoted # comments and trailing commas", () => {
    const rng = new Rng(0x64bae33);
    for (let trial = 0; trial < 100; trial++) {
      const pCount = rng.int(1, 20);
      const gCount = rng.int(1, 8);
      const rCount = rng.int(0, 30);

      const lines: string[] = [];
      if (rng.bool(0.3)) lines.push("\uFEFF# leading comment");
      lines.push("proxies:");
      for (let i = 0; i < pCount; i++) {
        // Inject '#' inside quoted proxy name so naive comment stripping would break
        const name = rng.bool(0.5) ? `"Node #${i} #tag"` : `'Node #${i}'`;
        lines.push(`  - name: ${name}`);
        lines.push(`    type: vless`);
        lines.push(`    server: s${i}.example.com`);
        lines.push(`    port: 443`);
      }
      lines.push("proxy-groups:");
      for (let i = 0; i < gCount; i++) {
        const trailingComma = rng.bool(0.5) ? "," : "";
        lines.push(`  - { name: "Group #${i}", type: select, proxies: [DIRECT${trailingComma}] }`);
      }
      lines.push("rules:");
      for (let i = 0; i < rCount; i++) {
        lines.push(`  - DOMAIN-SUFFIX,d${i}.example.com,Group #0 # inline comment`);
      }

      const res = parseClashSubscriptionYaml(lines.join("\n"));
      expect(res.ok).toBe(true);
      if (res.ok) {
        expect(res.proxyCount).toBe(pCount);
        expect(res.groupCount).toBe(gCount);
        expect(res.ruleCount).toBe(rCount);
      }
    }

    // Empty shell YAML (proxies: [] and no providers) MUST be rejected
    expect(parseClashSubscriptionYaml("proxies: []\nproxy-groups: []\nrules: []").ok).toBe(false);
    // Providers-only YAML MUST be accepted
    expect(parseClashSubscriptionYaml("proxy-providers:\n  airport:\n    type: http\n    url: https://example.com/p.yaml\n").ok).toBe(true);
  });

  // Commit 6201ac3 / provision-node.sh / validation.ts: anti-injection for extraProxiesYAML, Relay, Node ID, Slugify
  it("[Prop anti-injection] extraProxiesYAML rejects every unindented top-level key, null byte, and Unicode line separator", () => {
    const rng = new Rng(0x6201ac3);
    const badSeparators = ["\0", "\u0085", "\u2028", "\u2029"];
    for (let i = 0; i < 300; i++) {
      const name = rng.stringFrom("abcdefghijklmnopqrstuvwxyz0123456789 ", 1, 16).trim() || "node";
      const valid = `  - name: "${name}"\n    type: hysteria2\n    server: 1.2.3.4\n    port: 443`;
      const okRes = validateExtraProxiesYAML(valid);
      expect(okRes.ok).toBe(true);
      if (okRes.ok) {
        expect(okRes.names).toEqual([name]);
      }

      // Inject top-level key at 0 or 1 space indent -> MUST fail
      const indent = rng.bool() ? "" : " ";
      const key = rng.pick(["external-controller: 0.0.0.0:9090", "secret: hacked", "dns:", "tun:", "mode: direct"]);
      expect(validateExtraProxiesYAML(`${valid}\n${indent}${key}`).ok).toBe(false);

      // Inject control / unicode line separator -> MUST fail
      const sep = rng.pick(badSeparators);
      expect(validateExtraProxiesYAML(`  - name: A${sep}    type: vless`).ok).toBe(false);
    }
  });

  it("[Prop relay/nodeId/slug] slugifyNodeId always produces a valid node ID; relay validator blocks all option & traversal injections", () => {
    const rng = new Rng(0x7c8c604);
    const unicodePool = "日本东京节点HK-SG_01.23!@#$%^&*()[]{} /\\..";

    for (let i = 0; i < 400; i++) {
      const rawName = rng.stringFrom(unicodePool, 0, 80);
      const slug = slugifyNodeId(rawName);
      expect(slug.length).toBeGreaterThanOrEqual(1);
      expect(slug.length).toBeLessThanOrEqual(48);
      expect(validateNodeId(slug)).toBeNull();
      expect(validateSubscriptionId(slug)).toBeNull();
    }

    // Relay option/path/host injection attempts MUST always fail
    for (let i = 0; i < 300; i++) {
      const badHost = rng.pick([
        `-oProxyCommand=${rng.stringFrom("abc", 1, 6)}`,
        "0.0.0.0",
        "224.0.0.1",
        "ff02::1",
        "::",
        "host with space",
        "host;id",
        "host$(id)",
      ]);
      expect(validateRelayConfig({ host: badHost, user: "relay" })).not.toBeNull();

      const badUser = rng.pick(["-oEvil", "..", ".", "user name", "a;b", ""]);
      expect(validateRelayConfig({ host: "198.51.100.1", user: badUser })).not.toBeNull();

      const badPath = rng.pick([
        "relative/path",
        "/tmp/../etc/passwd",
        "/tmp/dir/",
        "/tmp/$HOME/key",
        "/tmp/%h/key",
        "/tmp/'quote'",
      ]);
      expect(
        validateRelayConfig({
          host: "198.51.100.1",
          user: "relay",
          identityFile: badPath,
        })
      ).not.toBeNull();

      const badPort = rng.pick([0, -1, 65536, 99999, 1.5]);
      expect(validateRelayConfig({ host: "198.51.100.1", user: "relay", port: badPort })).not.toBeNull();
    }
  });

  // Commit 18e6047 / 7c8c604: Crypto strict base64 bijection, JWT tamper resistance, password KDF
  it("[Prop crypto] RawStdBase64 and Base64Url form strict canonical bijections; JWT rejects any single-bit tamper or expiry", async () => {
    const rng = new Rng(0x18e6047);

    // 1. Canonical base64 bijections & rejection of padded/non-canonical strings
    for (let i = 0; i < 400; i++) {
      const buf = rng.bytes(rng.int(1, 64));
      const std = encodeRawStdBase64(buf);
      expect(std).not.toContain("=");
      expect(decodeRawStdBase64(std)).toEqual(buf);
      expect(decodeRawStdBase64(`${std}=`)).toBeNull();

      const url = encodeBase64Url(buf);
      expect(url).not.toContain("=");
      expect(url).not.toContain("+");
      expect(url).not.toContain("/");
      expect(decodeBase64Url(url)).toEqual(buf);
      expect(decodeBase64Url(`${url}=`)).toBeNull();
    }

    // 2. JWT sign/verify + single-char tamper resistance + exact expiry boundary
    let nowMs = Date.parse("2026-12-08T00:00:00Z");
    const tm = new TokenManager("property-secret-key-at-least-32-bytes!!", () => new Date(nowMs));
    for (let i = 0; i < 150; i++) {
      const ttl = rng.int(10, 3600);
      const { token } = tm.signAccessToken(
        {
          sub: `11111111-1111-4111-8111-${String(i).padStart(12, "0")}`,
          usr: `user_${i}`,
          adm: rng.bool(),
          did: `22222222-2222-4222-8222-${String(i).padStart(12, "0")}`,
          typ: rng.pick(["macos", "windows", "web-admin"]),
        },
        ttl
      );
      expect(tm.verifyAccessToken(token).kind).toBe("ok");

      // Tamper a character in the signature (last segment) -> MUST be invalid
      const parts = token.split(".");
      const sig = parts[2]!;
      const idx = rng.int(0, sig.length - 1);
      const origCh = sig[idx]!;
      const altCh = origCh === "A" ? "B" : "A";
      const tampered = `${parts[0]}.${parts[1]}.${sig.slice(0, idx)}${altCh}${sig.slice(idx + 1)}`;
      expect(tm.verifyAccessToken(tampered).kind).toBe("invalid");

      // Advance past TTL -> MUST be expired
      const saved = nowMs;
      nowMs += (ttl + 1) * 1000;
      expect(tm.verifyAccessToken(token).kind).toBe("expired");
      nowMs = saved;
    }

    // 3. Strong password generator & PBKDF2 round-trip (5 samples for speed)
    for (let i = 0; i < 5; i++) {
      const len = rng.int(14, 24);
      const pw = generateRandomPassword(len);
      expect(pw).toHaveLength(len);
      expect(/[A-Z]/.test(pw) && /[a-z]/.test(pw) && /[2-9]/.test(pw) && /[!@#%+\-_=]/.test(pw)).toBe(true);
      const hash = await hashPassword(pw);
      expect(await verifyPassword(pw, hash)).toBe(true);
      expect(await verifyPassword(`${pw}x`, hash)).toBe(false);
    }
  });

  // Traffic quota monotonicity, Asia/Shanghai month boundary, subscription-userinfo parsing, region & dedupe
  it("[Prop domain] traffic totals/quotas, UTC+8 month rollover, userinfo parser, and region normalization hold for random inputs", () => {
    const rng = new Rng(0x20261209);

    for (let i = 0; i < 300; i++) {
      const rx = rng.int(-100, 1_500_000_000_000);
      const tx = rng.int(-100, 1_500_000_000_000);
      const quota = rng.int(1_000_000_000, 5_000_000_000_000);
      const totals = makeTrafficTotals("2026-12", rx, tx);
      expect(totals.rxBytes).toBeGreaterThanOrEqual(0);
      expect(totals.txBytes).toBeGreaterThanOrEqual(0);
      expect(totals.totalBytes).toBe(totals.rxBytes + totals.txBytes);

      const summary = makeNodeTrafficSummary("2026-12", rx, tx, quota);
      if (summary.usagePercent >= 100) {
        expect(summary.warningLevel).toBe("exceeded");
      } else if (summary.usagePercent >= 80) {
        expect(summary.warningLevel).toBe("warning");
      } else {
        expect(summary.warningLevel).toBe("normal");
      }
    }

    // Asia/Shanghai (UTC+8) rollover boundary: 15:59:59Z stays in old month; 16:00:00Z enters new month
    const boundaries = [
      ["2026-01-31T15:59:59Z", "2026-01"],
      ["2026-01-31T16:00:00Z", "2026-02"],
      ["2026-12-31T15:59:59Z", "2026-12"],
      ["2026-12-31T16:00:00Z", "2027-01"],
    ] as const;
    for (const [iso, expected] of boundaries) {
      expect(currentPeriodMonth(new Date(iso))).toBe(expected);
    }

    // parseSubscriptionUserinfo preserves non-negative integer fields & rejects negatives
    for (let i = 0; i < 200; i++) {
      const up = rng.int(0, 10_000_000_000);
      const down = rng.int(0, 10_000_000_000);
      const total = rng.int(0, 50_000_000_000);
      const exp = rng.int(1_700_000_000, 2_000_000_000);
      const parsed = parseSubscriptionUserinfo(`upload=${up}; download=${down}; total=${total}; expire=${exp}`);
      expect(parsed.uploadBytes).toBe(up);
      expect(parsed.downloadBytes).toBe(down);
      expect(parsed.totalBytes).toBe(total);
      expect(typeof parsed.expireAt).toBe("string");
      expect(Date.parse(parsed.expireAt!)).toBe(exp * 1000);
    }

    // Region code normalization (UK -> GB, empty -> OTHER) & idempotence
    for (let i = 0; i < 200; i++) {
      const raw = rng.pick(["uk", "UK", " Uk ", "", "   ", "jp", "sg", "us", "hk"]);
      const once = normalizeRegionCode(raw);
      const twice = normalizeRegionCode(once);
      expect(once).toBe(twice);
      if (raw.trim().toUpperCase() === "UK") expect(once).toBe("GB");
      if (raw.trim() === "") expect(once).toBe("OTHER");
    }

    // dedupeStrings and cleanProtocols are idempotent and preserve first-seen order
    for (let i = 0; i < 200; i++) {
      const arr = Array.from({ length: rng.int(0, 15) }, () =>
        rng.pick(["wg", "WireGuard", "hy2", "Hysteria2", "vless", "VLESS", "  ", "trojan"])
      );
      const d1 = dedupeStrings(arr);
      expect(dedupeStrings(d1)).toEqual(d1);
      expect(new Set(d1).size).toBe(d1.length);

      const p1 = cleanProtocols(arr);
      expect(cleanProtocols(p1)).toEqual(p1);
      expect(new Set(p1).size).toBe(p1.length);
    }

    // WireGuard validator requires both [Interface] and [Peer] and rejects NUL bytes
    expect(validateWireGuardConfig("[Interface]\nPrivateKey=x\n[Peer]\nPublicKey=y")).toBeNull();
    expect(validateWireGuardConfig("[Interface]\n[Peer]\0")).not.toBeNull();
    expect(validateWireGuardConfig("[Interface]\nPrivateKey=x")).not.toBeNull();

    // DATE_ONLY invalid calendar dates (e.g. Feb 30, Apr 31) MUST be rejected
    for (const invalidDate of ["2026-02-29", "2026-02-30", "2026-04-31", "2026-13-01", "2026-00-10"]) {
      expect(parseOptionalTime(invalidDate).ok).toBe(false);
    }

    // System setting defaultMaxDevices bounds sanity
    expect(DEFAULT_MAX_DEVICES).toBeGreaterThanOrEqual(MIN_MAX_DEVICES);
    expect(DEFAULT_MAX_DEVICES).toBeLessThanOrEqual(MAX_MAX_DEVICES);
  });

  // P0 SSRF hardening: octal leading-zero IPv4, hex TLD, 198.18.0.0/15 Fake-IP, 192.0.0.0/24, release download URL guard
  it("[Prop P0-SSRF] blocks octal leading-zero IPv4, hex TLDs, 198.18/15 Fake-IP, 192.0.0/24, and private release download URLs", () => {
    const rng = new Rng(0x55af0002);

    // 1. Octal leading-zero IPv4 forms MUST be rejected
    for (let i = 0; i < 200; i++) {
      const octs = [
        `0${rng.int(1, 77)}`,
        String(rng.int(0, 255)),
        String(rng.int(0, 255)),
        String(rng.int(1, 254)),
      ];
      const pos = rng.int(0, 3);
      if (pos > 0) {
        octs[0] = String(rng.pick([10, 127, 172, 192]));
        octs[pos] = `0${rng.int(0, 77)}`;
      }
      const octalIp = octs.join(".");
      expect(parseIPv4Octets(octalIp)).toBeNull();
      expect(validatePublicHost(octalIp).ok).toBe(false);

      const privOctal = rng.pick([
        `012.${rng.int(0, 255)}.${rng.int(0, 255)}.${rng.int(1, 254)}`,
        `0177.0.0.${rng.int(1, 254)}`,
        `172.0${rng.int(20, 37)}.${rng.int(0, 255)}.${rng.int(1, 254)}`,
        `192.0250.${rng.int(0, 255)}.${rng.int(1, 254)}`,
      ]);
      expect(validatePublicHttpUrl(`https://${privOctal}/sub.yaml`).ok).toBe(false);
    }
    for (const sample of ["012.0.0.1", "172.032.0.1", "0177.0.0.1", "127.0.0.01"]) {
      expect(parseIPv4Octets(sample)).toBeNull();
      expect(validatePublicHost(sample).ok).toBe(false);
    }

    // 2. Hex literal TLD / host forms MUST be rejected
    for (let i = 0; i < 150; i++) {
      const hexTail = `0x${rng.int(1, 0xffff).toString(16)}`;
      const candidate = rng.bool()
        ? `127.0.0.${hexTail}`
        : `0x7f.0.0.${hexTail}`;
      expect(validatePublicHost(candidate).ok).toBe(false);
      expect(validatePublicHttpUrl(`https://${candidate}/sub.yaml`).ok).toBe(false);
    }
    expect(validatePublicHost("0x7f000001").ok).toBe(false);

    // 3. 198.18.0.0/15 (RFC 2544 / Fake-IP) & 192.0.0.0/24 MUST be blocked; TEST-NET 198.51.100/24 & 203.0.113/24 remain allowed
    for (let i = 0; i < 200; i++) {
      const fakeIp: [number, number, number, number] = [
        198,
        rng.pick([18, 19]),
        rng.int(0, 255),
        rng.int(0, 255),
      ];
      expect(isBlockedIPv4Octets(...fakeIp)).toBe(true);
      expect(validatePublicHost(fakeIp.join(".")).ok).toBe(false);

      const ietfProto: [number, number, number, number] = [192, 0, 0, rng.int(0, 255)];
      expect(isBlockedIPv4Octets(...ietfProto)).toBe(true);
      expect(validatePublicHost(ietfProto.join(".")).ok).toBe(false);
    }
    expect(isBlockedIPv4Octets(198, 51, 100, 10)).toBe(false);
    expect(isBlockedIPv4Octets(203, 0, 113, 10)).toBe(false);

    // 4. validateReleaseDownloadUrl rejects private/loopback/Fake-IP/hex HTTPS targets
    const blockedReleaseUrls = [
      "https://127.0.0.1/YG-VPN-1.0.0.dmg",
      "https://localhost/YG-VPN-1.0.0.dmg",
      "https://169.254.169.254/latest/YG-VPN-1.0.0.dmg",
      "https://198.18.0.1/YG-VPN-1.0.0.dmg",
      "https://192.0.0.1/YG-VPN-1.0.0.dmg",
      "https://[::1]/YG-VPN-1.0.0.dmg",
      "https://127.0.0.0x1/YG-VPN-1.0.0.dmg",
      "https://0177.0.0.1/YG-VPN-1.0.0.dmg",
    ];
    for (const badUrl of blockedReleaseUrls) {
      expect(validateReleaseDownloadUrl(badUrl, "macos")).toBeNull();
    }
    expect(
      validateReleaseDownloadUrl("https://releases.example.com/YG-VPN-1.0.0.dmg", "macos")
    ).toBe("https://releases.example.com/YG-VPN-1.0.0.dmg");
  });

  // P0 input validation: RFC3339 calendar overflow, strict email check, and tunnel IP pool exhaustion
  it("[Prop P0-validation] rejects overflowing RFC3339 dates, malformed emails, and throws on tunnel IP pool exhaustion", async () => {
    const invalidRfc3339 = [
      "2026-02-29T00:00:00Z",
      "2026-02-31T12:00:00Z",
      "2026-04-31T08:00:00+08:00",
      "2026-06-31T23:59:59Z",
      "2026-13-01T00:00:00Z",
      "2026-01-15T25:00:00Z",
      "2026-01-15T12:60:00Z",
      "2026-01-15T12:00:00+24:00",
    ];
    for (const badTs of invalidRfc3339) {
      expect(parseOptionalTime(badTs).ok).toBe(false);
    }
    const leapOk = parseOptionalTime("2024-02-29T23:59:59+08:00");
    expect(leapOk.ok).toBe(true);
    if (leapOk.ok) {
      expect(leapOk.value?.toISOString()).toBe("2024-02-29T15:59:59.000Z");
    }

    const badEmails = [
      "",
      "@",
      "a@",
      "@example.com",
      "a@b",
      "a b@example.com",
      "a@b@example.com",
      "user@example.com\n",
      "user\r@example.com",
      "user\0@example.com",
      "user\t@example.com",
      "user\x7f@example.com",
      `${"a".repeat(250)}@b.com`,
    ];
    for (const bad of badEmails) {
      expect(isValidEmail(bad)).toBe(false);
    }
    for (const good of ["admin@ygvpn.local", "alice@example.com", "a+b.c@sub.domain.org"]) {
      expect(isValidEmail(good)).toBe(true);
    }

    // Tunnel IP pool exhaustion MUST throw an explicit error rather than silently colliding on .254
    const db = new InMemoryControlPlaneDb();
    const userId = "11111111-1111-4111-8111-111111111111";
    db.state.nodes.push({
      id: "n-full",
      name: "Full Subnet",
      region_code: "JP",
      server_label: "JP",
      exit_ip: "198.51.100.1",
      status: "online",
      latency_ms: 10,
      protocols: ["WireGuard"],
      wireguard_config: "[Interface]\nAddress = 10.99.254.1/32\n[Peer]\nPublicKey = x",
      extra_proxies_yaml: null,
      protocol_type: null,
      endpoint_host: null,
      endpoint_port: null,
      relay_json: null,
      sort_order: 1,
      monthly_quota_bytes: 1_000_000_000_000,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    });
    db.state.userNodes.push({
      user_id: userId,
      node_id: "n-full",
      is_default: true,
      granted_by: null,
      granted_at: new Date().toISOString(),
    });
    for (let host = 2; host <= 254; host++) {
      db.state.devices.push({
        id: `dev-${host}`,
        user_id: userId,
        device_fingerprint: `fp-${host}`,
        device_name: `Dev ${host}`,
        os_version: "macOS",
        tunnel_ip: `10.99.254.${host}`,
        wg_public_key: "",
        refresh_token_hash: "",
        last_seen_at: new Date().toISOString(),
        revoked_at: null,
        created_at: new Date().toISOString(),
      });
    }
    await expect(allocateTunnelIP(db, userId)).rejects.toThrow("地址池已耗尽");
  });

  // P0 transactional ACID, password-reset device revocation, atomic login lockout, node_enroll cache protection & versioned R2 key
  it("[Prop P0-ACID/Security] rolls back partial writes on tx error, revokes devices on password reset, preserves node_enroll on full cache purge, and re-keys overridden release version", async () => {
    const nowMs = Date.parse("2026-12-09T08:00:00Z");
    const db = new InMemoryControlPlaneDb(() => new Date(nowMs));
    const deletedPeers: string[] = [];
    const r2 = makeInMemoryR2({});
    const dmgPayload = new TextEncoder().encode("override-version-dmg");
    const githubFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith("/releases/latest")) {
        return new Response(
          JSON.stringify({
            tag_name: "v1.0.3",
            name: "YG VPN v1.0.3",
            body: "Release notes",
            assets: [
              {
                id: 1,
                name: "YG-VPN-macOS-arm64.dmg",
                size: dmgPayload.byteLength,
                digest: `sha256:${VALID_SHA256}`,
                url: "https://api.github.com/repos/winjayzwj/YG-VPN/releases/assets/1",
                browser_download_url: "https://github.com/winjayzwj/YG-VPN/releases/download/v1.0.3/YG-VPN-macOS-arm64.dmg",
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/releases/assets/1")) {
        return new Response(dmgPayload, {
          status: 200,
          headers: {
            "Content-Type": "application/x-apple-diskimage",
            "Content-Length": String(dmgPayload.byteLength),
          },
        });
      }
      return new Response("not found", { status: 404 });
    };

    const env: WorkerEnv = {
      YG_TOKEN_SECRET: "prop-p0-test-token-secret-at-least-32-chars!!",
      ADMIN_BOOTSTRAP_TOKEN: "bootstrap-p0-token-123456",
      GITHUB_REPO: "winjayzwj/YG-VPN",
      GITHUB_TOKEN: "ghp_test_token",
      RELEASES_BUCKET: r2,
    };
    const app = createApp({
      createDb: () => db,
      closeDbPerRequest: false,
      createAgent: () => ({
        enabled: true,
        async putPeer() {},
        async deletePeer(pk: string) {
          deletedPeers.push(pk);
        },
      }),
      githubFetch,
      now: () => new Date(nowMs),
      enableRequestLogs: false,
    });

    const req = async (
      method: string,
      path: string,
      opts?: { cookie?: string; token?: string; body?: unknown; headers?: Record<string, string> }
    ) => {
      const headers: Record<string, string> = { ...(opts?.headers ?? {}) };
      if (opts?.cookie) headers["Cookie"] = opts.cookie;
      if (opts?.token) headers["Authorization"] = `Bearer ${opts.token}`;
      let body: string | undefined;
      if (opts?.body !== undefined) {
        headers["Content-Type"] = "application/json";
        body = JSON.stringify(opts.body);
      }
      const res = await app.fetch(
        new Request(`https://vpn.example.com${path}`, { method, headers, body }),
        env
      );
      return {
        status: res.status,
        json: (await res.json()) as Record<string, unknown>,
        headers: res.headers,
      };
    };

    const sampleWg =
      "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.66.66.2/32\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

    await req("POST", "/api/v1/admin/bootstrap-init", {
      headers: { "X-Bootstrap-Token": env.ADMIN_BOOTSTRAP_TOKEN! },
      body: { username: "admin", email: "admin@example.com", password: "AdminPassword123!" },
    });
    const adminLogin = await req("POST", "/api/v1/auth/login", {
      body: { identifier: "admin", password: "AdminPassword123!", clientType: "web-admin" },
    });
    const cookie = (adminLogin.headers.get("set-cookie") ?? "").split(";")[0]!;

    // Seed two nodes and an account assigned to n1 with maxDevices=1
    expect(
      (
        await req("POST", "/api/v1/admin/nodes", {
          cookie,
          body: {
            id: "n1",
            name: "Node 1",
            regionCode: "JP",
            serverLabel: "Tokyo",
            exitIP: "198.51.100.1",
            wireGuardConfig: sampleWg,
          },
        })
      ).status
    ).toBe(201);
    expect(
      (
        await req("POST", "/api/v1/admin/nodes", {
          cookie,
          body: {
            id: "n2",
            name: "Node 2",
            regionCode: "SG",
            serverLabel: "Singapore",
            exitIP: "198.51.100.2",
            wireGuardConfig: sampleWg,
          },
        })
      ).status
    ).toBe(201);

    const accRes = await req("POST", "/api/v1/admin/accounts", {
      cookie,
      body: {
        username: "alice",
        email: "alice@example.com",
        password: "OldPassword!1",
        maxDevices: 1,
        nodeIds: ["n1"],
      },
    });
    expect(accRes.status).toBe(201);
    const aliceId = String((accRes.json["account"] as Record<string, unknown>)["id"]);

    // 1. ACID rollback: PATCH with valid nodeIds + invalid subscriptionIds returns 400 and leaves user_nodes intact
    const badPatch = await req("PATCH", `/api/v1/admin/accounts/${aliceId}`, {
      cookie,
      body: { nodeIds: ["n2"], subscriptionIds: ["sub_does_not_exist"] },
    });
    expect(badPatch.status).toBe(400);
    expect(
      db.state.userNodes.filter((un) => un.user_id === aliceId).map((un) => un.node_id)
    ).toEqual(["n1"]);

    // 2. Password reset by admin revokes active devices, invalidates old refresh token, bumps syncVersion, and notifies agent
    const aliceLogin1 = await req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "alice",
        password: "OldPassword!1",
        clientType: "macos",
        deviceFingerprint: "fp-old-1",
        deviceName: "Old Mac",
        wgPublicKey: "pubkey-alice-old",
      },
    });
    expect(aliceLogin1.status).toBe(200);
    const oldRefresh = String(aliceLogin1.json["refreshToken"]);
    const prevSyncVersion = Number(
      (aliceLogin1.json["user"] as Record<string, unknown>)["syncVersion"]
    );

    const pwReset = await req("PATCH", `/api/v1/admin/accounts/${aliceId}`, {
      cookie,
      body: { password: "NewPassword!2" },
    });
    expect(pwReset.status).toBe(200);
    const resetAcc = pwReset.json["account"] as Record<string, unknown>;
    expect(Number(resetAcc["syncVersion"])).toBe(prevSyncVersion + 1);
    expect(deletedPeers).toContain("pubkey-alice-old");

    const oldRefreshRes = await req("POST", "/api/v1/auth/refresh", {
      body: { refreshToken: oldRefresh },
    });
    expect(oldRefreshRes.status).toBe(401);

    // 3. Device quota 403 does not reset failed_login_attempts; atomic lockout triggers accurately on 5th failure
    const aliceLogin2 = await req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "alice",
        password: "NewPassword!2",
        clientType: "macos",
        deviceFingerprint: "fp-new-1",
      },
    });
    expect(aliceLogin2.status).toBe(200);

    for (let i = 0; i < 2; i++) {
      const wrong = await req("POST", "/api/v1/auth/login", {
        body: {
          identifier: "alice",
          password: "wrong-password",
          clientType: "macos",
          deviceFingerprint: "fp-new-2",
        },
      });
      expect(wrong.status).toBe(401);
    }
    expect(db.state.users.find((u) => u.id === aliceId)?.failed_login_attempts).toBe(2);

    const quotaBlocked = await req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "alice",
        password: "NewPassword!2",
        clientType: "macos",
        deviceFingerprint: "fp-new-2",
      },
    });
    expect(quotaBlocked.status).toBe(403);
    expect(db.state.users.find((u) => u.id === aliceId)?.failed_login_attempts).toBe(2);

    // 3 more failures reach 5 -> atomic lockout
    for (let i = 0; i < 2; i++) {
      const wrong = await req("POST", "/api/v1/auth/login", {
        body: {
          identifier: "alice",
          password: "wrong-password",
          clientType: "macos",
          deviceFingerprint: "fp-new-2",
        },
      });
      expect(wrong.status).toBe(401);
    }
    const locked = await req("POST", "/api/v1/auth/login", {
      body: {
        identifier: "alice",
        password: "wrong-password",
        clientType: "macos",
        deviceFingerprint: "fp-new-2",
      },
    });
    expect(locked.status).toBe(429);
    expect((locked.json["error"] as Record<string, unknown>)["code"]).toBe("account_locked");

    // 4. Node register 409 rolls back token consumption, and full cache purge preserves node_enroll tokens
    const conflictEnroll = await req("POST", "/api/v1/admin/nodes/enroll-token", {
      cookie,
      body: { id: "n1", name: "Existing Node", regionCode: "JP", allowOverwrite: false },
    });
    expect(conflictEnroll.status).toBe(201);
    const conflictReg = await req("POST", "/api/v1/nodes/register", {
      token: String(conflictEnroll.json["token"]),
      body: { wireGuardConfig: sampleWg },
    });
    expect(conflictReg.status).toBe(409);
    expect(db.state.appCache.some((e) => e.namespace === "node_enroll")).toBe(true);

    const newEnroll = await req("POST", "/api/v1/admin/nodes/enroll-token", {
      cookie,
      body: { id: "n3", name: "Node 3", regionCode: "US" },
    });
    expect(newEnroll.status).toBe(201);
    const newEnrollToken = String(newEnroll.json["token"]);

    // Populate bootstrap cache, then purge all general cache
    await req("GET", "/api/v1/admin/bootstrap", { cookie });
    expect(db.state.appCache.some((e) => e.namespace === "bootstrap")).toBe(true);

    const purgeAll = await req("DELETE", "/api/v1/admin/cache", { cookie });
    expect(purgeAll.status).toBe(200);
    expect(db.state.appCache.some((e) => e.namespace === "bootstrap")).toBe(false);
    expect(db.state.appCache.some((e) => e.namespace === "node_enroll")).toBe(true);

    // Enrollment token still succeeds after full cache purge
    const okReg = await req("POST", "/api/v1/nodes/register", {
      token: newEnrollToken,
      body: { wireGuardConfig: sampleWg },
    });
    expect(okReg.status).toBe(201);

    // 5. GitHub publish with overridden version regenerates R2 filename using final version
    const ghPub = await req("POST", "/api/v1/admin/releases/github-publish", {
      cookie,
      body: { version: "1.0.4" },
    });
    expect(ghPub.status).toBe(201);
    const ghMeta = ghPub.json["github"] as Record<string, unknown>;
    const relMeta = ghPub.json["release"] as Record<string, unknown>;
    expect(ghMeta["r2Key"]).toBe("YG-VPN-v1.0.4-macOS-arm64.dmg");
    expect(String(relMeta["downloadUrl"])).toContain("YG-VPN-v1.0.4-macOS-arm64.dmg");
    expect(await r2.head("YG-VPN-v1.0.4-macOS-arm64.dmg")).not.toBeNull();
  });

  // Phase B perf: ETag/304 on public release JSON, Range/206 + conditional 304 on R2 downloads, bounded probe race
  it("[Prop B-perf] release JSON answers 304 on If-None-Match, R2 download honors Range/If-None-Match, and probe race returns first success while earlier target is pending", async () => {
    const data = new TextEncoder().encode("0123456789");
    const asStream = (bytes: Uint8Array) =>
      new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(bytes);
          controller.close();
        },
      });
    const bucket: R2ReleaseBucket = {
      async head(key) {
        return key === "YG-VPN-9.9.9.dmg" ? { key, size: data.byteLength, httpEtag: '"e1"' } : null;
      },
      async get(key, opts) {
        if (key !== "YG-VPN-9.9.9.dmg") return null;
        const ranged = Boolean(opts?.range?.get("Range"));
        return {
          key,
          size: data.byteLength,
          httpEtag: '"e1"',
          range: ranged ? { offset: 2, length: 3 } : undefined,
          body: asStream(ranged ? data.slice(2, 5) : data),
        };
      },
      async put() {
        return null;
      },
    };
    const app = createApp({
      createDb: () => new InMemoryControlPlaneDb(),
      closeDbPerRequest: false,
      enableRequestLogs: false,
    });
    const env: WorkerEnv = {
      YG_TOKEN_SECRET: "prop-b-test-token-secret-at-least-32-chars!!",
      RELEASES_BUCKET: bucket,
    };
    const fetchRaw = (path: string, init?: RequestInit) =>
      app.fetch(new Request(`https://vpn.example.com${path}`, init), env);

    // 1. Public release JSON carries a weak ETag; matching If-None-Match yields bodiless 304
    const rel1 = await fetchRaw("/api/v1/client/release?platform=macos");
    expect(rel1.status).toBe(200);
    const etag = rel1.headers.get("etag") ?? "";
    expect(etag).toMatch(/^W\/".+"$/);
    const rel2 = await fetchRaw("/api/v1/client/release?platform=macos", {
      headers: { "If-None-Match": etag },
    });
    expect(rel2.status).toBe(304);
    expect(await rel2.text()).toBe("");
    const relOther = await fetchRaw("/api/v1/client/release?platform=macos", {
      headers: { "If-None-Match": 'W/"stale"' },
    });
    expect(relOther.status).toBe(200);

    // 2. R2 download: Range -> 206 with exact Content-Range; If-None-Match -> 304 for GET and HEAD
    const ranged = await fetchRaw("/api/v1/client/release/download/YG-VPN-9.9.9.dmg", {
      headers: { Range: "bytes=2-4" },
    });
    expect(ranged.status).toBe(206);
    expect(ranged.headers.get("content-range")).toBe("bytes 2-4/10");
    expect(ranged.headers.get("content-length")).toBe("3");
    expect(await ranged.text()).toBe("234");

    const full = await fetchRaw("/api/v1/client/release/download/YG-VPN-9.9.9.dmg");
    expect(full.status).toBe(200);
    expect(full.headers.get("accept-ranges")).toBe("bytes");
    expect(await full.text()).toBe("0123456789");

    for (const method of ["GET", "HEAD"]) {
      const notModified = await fetchRaw("/api/v1/client/release/download/YG-VPN-9.9.9.dmg", {
        method,
        headers: { "If-None-Match": '"e1"' },
      });
      expect(notModified.status).toBe(304);
      expect(notModified.headers.get("etag")).toBe('"e1"');
    }

    // 3. Probe race: first-launched target never settles, second succeeds -> result returns without waiting
    let releaseFirst: ((r: TcpProbeResult) => void) | undefined;
    const calls: string[] = [];
    const raceNode: NodeRow = {
      id: "race-1",
      name: "Race",
      region_code: "JP",
      server_label: "Tokyo",
      exit_ip: "198.51.100.7",
      status: "online",
      latency_ms: null,
      protocols: ["VLESS"],
      wireguard_config: "",
      extra_proxies_yaml: `  - name: "A"\n    type: vless\n    server: 198.51.100.7\n    port: 443\n    network: tcp\n  - name: "B"\n    type: vless\n    server: 203.0.113.7\n    port: 443\n    network: tcp`,
      protocol_type: null,
      endpoint_host: null,
      endpoint_port: null,
      relay_json: null,
      sort_order: 1,
      monthly_quota_bytes: 1_000_000_000_000,
      created_at: "2026-12-09T00:00:00Z",
      updated_at: "2026-12-09T00:00:00Z",
    };
    const probe = await probeNodeLatency(raceNode, {
      probeTcp: (hostname) => {
        calls.push(hostname);
        if (calls.length === 1) {
          return new Promise<TcpProbeResult>((resolve) => {
            releaseFirst = resolve;
          });
        }
        return Promise.resolve({ ok: true, latencyMs: 42 });
      },
    });
    expect(calls.length).toBe(2);
    expect(probe.ok).toBe(true);
    expect(probe.latencyMs).toBe(42);
    expect(String(probe.target)).toContain(calls[1]!);
    releaseFirst?.({ ok: false, latencyMs: null, error: "连接超时" });
  });
});
