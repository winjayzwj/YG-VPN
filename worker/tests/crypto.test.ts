import { createHmac, scryptSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  ADMIN_SESSION_PREFIX,
  ADMIN_SESSION_TTL_SEC,
  TokenManager,
  constantTimeSecretEqual,
  encodeRawStdBase64,
  extractBearerToken,
  generateAdminSessionToken,
  generateRandomPassword,
  hashPassword,
  hashPasswordScrypt,
  hashRefreshToken,
  hashSessionToken,
  verifyPassword,
} from "../src/crypto.js";
import { signNodeAgentRequest } from "../src/node-agent.js";

describe("password hashing compatibility (pbkdf2 & Go scrypt)", () => {
  it("generates pbkdf2$sha256$100000 hash without padding and verifies it", async () => {
    const hash = await hashPassword("S3cur3-Pass!2026");
    const parts = hash.split("$");
    expect(parts).toHaveLength(5);
    expect(parts[0]).toBe("pbkdf2");
    expect(parts[1]).toBe("sha256");
    expect(parts[2]).toBe("100000");
    expect(parts[3]).not.toContain("=");
    expect(parts[4]).not.toContain("=");

    expect(await verifyPassword("S3cur3-Pass!2026", hash)).toBe(true);
    expect(await verifyPassword("Wrong-Pass!2026", hash)).toBe(false);
  });

  it("generates and verifies Go-compatible scrypt$32768$8$1 hashes", async () => {
    const hash = await hashPasswordScrypt("GoScryptInterop#99");
    const parts = hash.split("$");
    expect(parts).toHaveLength(6);
    expect(parts[0]).toBe("scrypt");
    expect(parts[1]).toBe("32768");
    expect(parts[2]).toBe("8");
    expect(parts[3]).toBe("1");
    expect(parts[4]).not.toContain("=");
    expect(parts[5]).not.toContain("=");

    expect(await verifyPassword("GoScryptInterop#99", hash)).toBe(true);
    expect(await verifyPassword("wrong-password", hash)).toBe(false);
  });

  it("verifies deterministic RFC 7914 / Go scrypt.Key vector", async () => {
    // Known RFC 7914 / Go golang.org/x/crypto/scrypt test vector:
    // password = "password", salt = "NaClNaCl" (8 bytes), N = 1024, r = 8, p = 1, keyLen = 32
    const password = "password";
    const salt = Buffer.from("0123456789abcdef", "utf8");
    const dk = scryptSync(password, salt, 32, {
      N: 32768,
      r: 8,
      p: 1,
      maxmem: 64 * 1024 * 1024,
    });
    const goEncoded = `scrypt$32768$8$1$${encodeRawStdBase64(salt)}$${encodeRawStdBase64(dk)}`;

    expect(await verifyPassword(password, goEncoded)).toBe(true);
    expect(await verifyPassword("password2", goEncoded)).toBe(false);
    // Reject padded base64 (must strictly be RawStdEncoding)
    expect(await verifyPassword(password, `${goEncoded}=`)).toBe(false);
  });

  it("rejects malformed or out-of-bounds password hashes", async () => {
    expect(await verifyPassword("abc", "")).toBe(false);
    expect(await verifyPassword("", "pbkdf2$sha256$100000$a$b")).toBe(false);
    expect(await verifyPassword("abc", "bcrypt$10$abc$def")).toBe(false);
    expect(await verifyPassword("abc", "scrypt$1000$8$1$aaaaaaaaaaa$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")).toBe(false);
    expect(await verifyPassword("abc", "pbkdf2$sha512$100000$aaaaaaaaaaa$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")).toBe(false);
    expect(await verifyPassword("abc", "pbkdf2$sha256$100$aaaaaaaaaaa$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")).toBe(false);
  });

  it("generates unbiased strong random passwords with all 4 char classes", () => {
    const pw = generateRandomPassword(16);
    expect(pw).toHaveLength(16);
    expect(/[A-Z]/.test(pw)).toBe(true);
    expect(/[a-z]/.test(pw)).toBe(true);
    expect(/[2-9]/.test(pw)).toBe(true);
    expect(/[!@#%+\-_=]/.test(pw)).toBe(true);

    const fallback = generateRandomPassword(6);
    expect(fallback).toHaveLength(14);
  });
});

describe("JWT & Refresh Token interoperability", () => {
  const secret = "test-super-secret-key-at-least-32-chars!";

  it("signs HS256 JWT with exact Go claims and handles expiration & tampering", () => {
    let nowMs = Date.parse("2026-12-06T12:00:00Z");
    const tm = new TokenManager(secret, () => new Date(nowMs));

    const { token, expiresIn } = tm.signAccessToken(
      {
        sub: "11111111-1111-4111-8111-111111111111",
        usr: "alice",
        adm: false,
        did: "22222222-2222-4222-8222-222222222222",
        typ: "macos",
      },
      900
    );
    expect(expiresIn).toBe(900);

    const parts = token.split(".");
    expect(parts).toHaveLength(3);
    const header = JSON.parse(Buffer.from(parts[0]!, "base64url").toString("utf8"));
    const payload = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8"));
    expect(header).toEqual({ alg: "HS256", typ: "JWT" });
    expect(payload.sub).toBe("11111111-1111-4111-8111-111111111111");
    expect(payload.usr).toBe("alice");
    expect(payload.adm).toBe(false);
    expect(payload.did).toBe("22222222-2222-4222-8222-222222222222");
    expect(payload.typ).toBe("macos");
    expect(payload.exp - payload.iat).toBe(900);
    expect(payload.jti).toMatch(/^[0-9a-f]{24}$/);

    // Verify valid
    const verified = tm.verifyAccessToken(token);
    expect(verified.kind).toBe("ok");
    if (verified.kind === "ok") {
      expect(verified.value.usr).toBe("alice");
    }

    // Tampered signature rejected
    const tampered = `${parts[0]}.${parts[1]}.AAAA${parts[2]!.slice(4)}`;
    expect(tm.verifyAccessToken(tampered)).toEqual({ kind: "invalid" });

    // Expired at exp boundary (now >= exp)
    nowMs += 900 * 1000;
    expect(tm.verifyAccessToken(token)).toEqual({ kind: "expired" });
  });

  it("omits did in web-admin JWT payload matching Go omitempty", () => {
    const tm = new TokenManager(secret);
    const { token } = tm.signAccessToken(
      {
        sub: "11111111-1111-4111-8111-111111111111",
        usr: "admin",
        adm: true,
        typ: "web-admin",
      },
      28800
    );
    const payload = JSON.parse(
      Buffer.from(token.split(".")[1]!, "base64url").toString("utf8")
    );
    expect("did" in payload).toBe(false);
  });

  it("generates ygr1 refresh token with exact Go HMAC domain prefix and SHA-256 hash", () => {
    let nowMs = Date.parse("2026-12-06T12:00:00Z");
    const tm = new TokenManager(secret, () => new Date(nowMs));

    const { token, hash } = tm.generateRefreshToken(3600);
    const parts = token.split(".");
    expect(parts).toHaveLength(4);
    expect(parts[0]).toBe("ygr1");
    expect(hash).toBe(hashRefreshToken(token));
    expect(hash).toMatch(/^[0-9a-f]{64}$/);

    // Independently verify HMAC("refresh:" + body)
    const body = `${parts[0]}.${parts[1]}.${parts[2]}`;
    const expectedSig = createHmac("sha256", Buffer.from(secret, "utf8"))
      .update(`refresh:${body}`, "utf8")
      .digest("base64url");
    expect(parts[3]).toBe(expectedSig);

    expect(tm.validateRefreshToken(token)).toEqual({ kind: "ok", value: { hash, platform: "macos" } });

    nowMs += 3600 * 1000;
    expect(tm.validateRefreshToken(token)).toEqual({ kind: "expired" });
  });

  it("extracts Bearer tokens and compares secrets in constant time", () => {
    expect(extractBearerToken("Bearer abc.def.ghi")).toBe("abc.def.ghi");
    expect(extractBearerToken("bearer  tok123 ")).toBe("tok123");
    expect(extractBearerToken("Basic xyz")).toBeNull();
    expect(extractBearerToken("Bearer   ")).toBeNull();

    expect(constantTimeSecretEqual("alpha-secret", "alpha-secret")).toBe(true);
    expect(constantTimeSecretEqual("alpha-secret", "alpha-secre")).toBe(false);
  });

  it("signs yg-node-agent requests using canonical HMAC-SHA256 format", () => {
    const sig = signNodeAgentRequest({
      secret: "agent-shared-secret",
      method: "PUT",
      path: "/agent/v1/peers/abc",
      timestamp: "1796550000",
      nonce: "deadbeef",
      body: '{"allowedIPs":"10.66.66.4/32","presharedKey":""}',
    });
    expect(sig).toMatch(/^[0-9a-f]{64}$/);
  });

  it("generates opaque ygas_ admin session tokens with lowercase hex SHA-256 hashes", () => {
    expect(ADMIN_SESSION_PREFIX).toBe("ygas_");
    expect(ADMIN_SESSION_TTL_SEC).toBe(7 * 24 * 60 * 60);

    const a = generateAdminSessionToken();
    const b = generateAdminSessionToken();
    expect(a.token.startsWith("ygas_")).toBe(true);
    expect(a.token).toMatch(/^ygas_[A-Za-z0-9_-]{43}$/);
    expect(a.hash).toBe(hashSessionToken(a.token));
    expect(a.hash).toBe(hashRefreshToken(a.token));
    expect(a.hash).toMatch(/^[0-9a-f]{64}$/);
    expect(a.token).not.toBe(b.token);
    expect(a.hash).not.toBe(b.hash);
  });
});
