import {
  createHash,
  createHmac,
  randomBytes,
  scrypt as nodeScrypt,
  timingSafeEqual,
} from "node:crypto";

import type { AppReleasePlatform } from "./types.js";

export const SCRYPT_N = 32768;
export const SCRYPT_R = 8;
export const SCRYPT_P = 1;
export const SCRYPT_KEY_LEN = 32;
export const SCRYPT_SALT_SIZE = 16;

export const PBKDF2_ITERATIONS = 100_000;
export const PBKDF2_KEY_LEN = 32;
export const PBKDF2_SALT_SIZE = 16;

export const MAX_FAILED_LOGIN_ATTEMPTS = 5;
export const ACCOUNT_LOCKOUT_MS = 15 * 60 * 1000;

export const CLIENT_ACCESS_TOKEN_TTL_SEC = 15 * 60;
export const CLIENT_REFRESH_TOKEN_TTL_SEC = 30 * 24 * 60 * 60;
export const ADMIN_SESSION_TTL_SEC = 7 * 24 * 60 * 60;
export const ADMIN_SESSION_PREFIX = "ygas_";

export type TokenVerifyResult<T> =
  | { kind: "ok"; value: T }
  | { kind: "expired" }
  | { kind: "invalid" };

export interface TokenClaims {
  sub: string;
  usr: string;
  adm: boolean;
  did?: string;
  typ: AppReleasePlatform | "web-admin";
  iat: number;
  exp: number;
  jti: string;
}

interface JwtHeader {
  alg?: unknown;
  typ?: unknown;
}

const RAW_STD_B64_RE = /^[A-Za-z0-9+/]+$/;
const RAW_URL_B64_RE = /^[A-Za-z0-9_-]+$/;

// Precomputed PBKDF2 dummy hash so unknown-account login incurs matching KDF cost.
// Format: pbkdf2$sha256$100000$<16B raw-b64 salt>$<32B raw-b64 dk>
const DUMMY_PBKDF2_HASH =
  "pbkdf2$sha256$100000$eWd2cG4tZHVtbXktc2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

export function encodeRawStdBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64").replace(/=+$/, "");
}

export function decodeRawStdBase64(raw: string): Uint8Array | null {
  if (!raw || raw.length % 4 === 1 || !RAW_STD_B64_RE.test(raw)) {
    return null;
  }
  const padLen = (4 - (raw.length % 4)) % 4;
  const padded = raw + "=".repeat(padLen);
  const decoded = Buffer.from(padded, "base64");
  if (encodeRawStdBase64(decoded) !== raw) {
    return null;
  }
  return new Uint8Array(decoded.buffer, decoded.byteOffset, decoded.byteLength);
}

export function encodeBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export function decodeBase64Url(raw: string): Uint8Array | null {
  if (!raw || raw.length % 4 === 1 || !RAW_URL_B64_RE.test(raw)) {
    return null;
  }
  const std = raw.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (std.length % 4)) % 4;
  const decoded = Buffer.from(std + "=".repeat(padLen), "base64");
  if (encodeBase64Url(decoded) !== raw) {
    return null;
  }
  return new Uint8Array(decoded.buffer, decoded.byteOffset, decoded.byteLength);
}

function scryptAsync(
  password: string,
  salt: Uint8Array,
  keyLen: number,
  n: number,
  r: number,
  p: number
): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const maxmem = Math.max(64 * 1024 * 1024, 128 * n * r * 2);
    nodeScrypt(
      Buffer.from(password, "utf8"),
      Buffer.from(salt),
      keyLen,
      { N: n, r, p, maxmem },
      (err, derivedKey) => {
        if (err) {
          reject(err);
          return;
        }
        resolve(
          new Uint8Array(
            derivedKey.buffer,
            derivedKey.byteOffset,
            derivedKey.byteLength
          )
        );
      }
    );
  });
}

async function pbkdf2Sha256Async(
  password: string,
  salt: Uint8Array,
  iterations: number,
  keyLen: number
): Promise<Uint8Array> {
  const encoder = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const saltBuf = new Uint8Array(salt);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: saltBuf,
      iterations,
    },
    keyMaterial,
    keyLen * 8
  );
  return new Uint8Array(bits);
}

export function constantTimeBytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  return timingSafeEqual(a, b);
}

export function constantTimeSecretEqual(a: string, b: string): boolean {
  const ha = createHash("sha256").update(a, "utf8").digest();
  const hb = createHash("sha256").update(b, "utf8").digest();
  return timingSafeEqual(ha, hb);
}

/**
 * Hashes a plaintext password using PBKDF2-SHA256 (100000 iterations),
 * preferred on Cloudflare Workers for low CPU overhead.
 * Format: pbkdf2$sha256$<iterations>$<raw-b64-salt>$<raw-b64-dk>
 */
export async function hashPassword(password: string): Promise<string> {
  if (!password) {
    throw new Error("password must not be empty");
  }
  const salt = new Uint8Array(PBKDF2_SALT_SIZE);
  crypto.getRandomValues(salt);
  const dk = await pbkdf2Sha256Async(
    password,
    salt,
    PBKDF2_ITERATIONS,
    PBKDF2_KEY_LEN
  );
  return `pbkdf2$sha256$${PBKDF2_ITERATIONS}$${encodeRawStdBase64(salt)}$${encodeRawStdBase64(dk)}`;
}

/**
 * Hashes a plaintext password using scrypt with legacy-compatible parameters
 * (N=32768, r=8, p=1, 16B salt, 32B key, RawStdBase64 without '=' padding).
 * Format: scrypt$N$r$p$<raw-b64-salt>$<raw-b64-dk>
 */
export async function hashPasswordScrypt(
  password: string,
  params?: { n?: number; r?: number; p?: number }
): Promise<string> {
  if (!password) {
    throw new Error("password must not be empty");
  }
  const n = params?.n ?? SCRYPT_N;
  const r = params?.r ?? SCRYPT_R;
  const p = params?.p ?? SCRYPT_P;
  const salt = new Uint8Array(SCRYPT_SALT_SIZE);
  crypto.getRandomValues(salt);
  const dk = await scryptAsync(password, salt, SCRYPT_KEY_LEN, n, r, p);
  return `scrypt$${n}$${r}$${p}$${encodeRawStdBase64(salt)}$${encodeRawStdBase64(dk)}`;
}

/**
 * Verifies a plaintext password against either:
 *   - scrypt$N$r$p$<raw-b64-salt>$<raw-b64-dk>
 *   - pbkdf2$sha256$<iterations>$<raw-b64-salt>$<raw-b64-dk>
 */
export async function verifyPassword(
  password: string,
  encoded: string
): Promise<boolean> {
  if (!password || !encoded) {
    return false;
  }
  const parts = encoded.split("$");
  if (parts[0] === "scrypt") {
    if (parts.length !== 6) {
      return false;
    }
    const n = Number(parts[1]);
    const r = Number(parts[2]);
    const p = Number(parts[3]);
    if (
      !Number.isInteger(n) ||
      n < 1024 ||
      n > 1 << 20 ||
      (n & (n - 1)) !== 0
    ) {
      return false;
    }
    if (!Number.isInteger(r) || r < 1 || r > 64) {
      return false;
    }
    if (!Number.isInteger(p) || p < 1 || p > 16) {
      return false;
    }
    const salt = decodeRawStdBase64(parts[4] ?? "");
    if (!salt || salt.length < 8 || salt.length > 64) {
      return false;
    }
    const expected = decodeRawStdBase64(parts[5] ?? "");
    if (!expected || expected.length < 16 || expected.length > 128) {
      return false;
    }
    try {
      const derived = await scryptAsync(password, salt, expected.length, n, r, p);
      return constantTimeBytesEqual(derived, expected);
    } catch {
      return false;
    }
  }

  if (parts[0] === "pbkdf2") {
    if (parts.length !== 5 || parts[1] !== "sha256") {
      return false;
    }
    const iterations = Number(parts[2]);
    if (
      !Number.isInteger(iterations) ||
      iterations < 10_000 ||
      iterations > 1_000_000
    ) {
      return false;
    }
    const salt = decodeRawStdBase64(parts[3] ?? "");
    if (!salt || salt.length < 8 || salt.length > 64) {
      return false;
    }
    const expected = decodeRawStdBase64(parts[4] ?? "");
    if (!expected || expected.length < 16 || expected.length > 128) {
      return false;
    }
    try {
      const derived = await pbkdf2Sha256Async(
        password,
        salt,
        iterations,
        expected.length
      );
      return constantTimeBytesEqual(derived, expected);
    } catch {
      return false;
    }
  }

  return false;
}

export async function dummyVerifyPassword(password: string): Promise<void> {
  await verifyPassword(password || "dummy", DUMMY_PBKDF2_HASH);
}

function randomIntUnbiased(maxExclusive: number): number {
  if (maxExclusive <= 0 || maxExclusive > 256) {
    throw new Error("maxExclusive out of range");
  }
  const limit = Math.floor(256 / maxExclusive) * maxExclusive;
  const buf = new Uint8Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    const v = buf[0] ?? 0;
    if (v < limit) {
      return v % maxExclusive;
    }
  }
}

export function generateRandomPassword(length = 14): string {
  const targetLen = length < 12 ? 14 : length;
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const lower = "abcdefghijkmnopqrstuvwxyz";
  const digits = "23456789";
  const symbols = "!@#%+-_=";
  const all = upper + lower + digits + symbols;

  const pick = (charset: string): string =>
    charset.charAt(randomIntUnbiased(charset.length));

  const required = [upper, lower, digits, symbols];
  const chars: string[] = [];
  for (const set of required) {
    chars.push(pick(set));
  }
  for (let i = required.length; i < targetLen; i++) {
    chars.push(pick(all));
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIntUnbiased(i + 1);
    const tmp = chars[i]!;
    chars[i] = chars[j]!;
    chars[j] = tmp;
  }
  return chars.join("");
}

export function randomHex(nBytes: number): string {
  return randomBytes(nBytes).toString("hex");
}

export function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export function hashRefreshToken(token: string): string {
  return sha256Hex(token);
}

export function hashSessionToken(token: string): string {
  return hashRefreshToken(token);
}

export function generateAdminSessionToken(): { token: string; hash: string } {
  const rnd = new Uint8Array(32);
  crypto.getRandomValues(rnd);
  const token = `${ADMIN_SESSION_PREFIX}${encodeBase64Url(rnd)}`;
  return { token, hash: hashSessionToken(token) };
}

export function extractBearerToken(authHeader: string | null | undefined): string | null {
  const trimmed = (authHeader ?? "").trim();
  if (trimmed.length < 8) {
    return null;
  }
  if (trimmed.slice(0, 7).toLowerCase() !== "bearer ") {
    return null;
  }
  const tok = trimmed.slice(7).trim();
  return tok === "" ? null : tok;
}

export class TokenManager {
  private readonly secret: Buffer;
  private readonly nowFn: () => Date;

  constructor(secret: string, nowFn?: () => Date) {
    if (secret.length < 16) {
      throw new Error("YG_TOKEN_SECRET must be at least 16 characters");
    }
    this.secret = Buffer.from(secret, "utf8");
    this.nowFn = nowFn ?? (() => new Date());
  }

  private signBytes(data: string): Uint8Array {
    const digest = createHmac("sha256", this.secret)
      .update(data, "utf8")
      .digest();
    return new Uint8Array(digest.buffer, digest.byteOffset, digest.byteLength);
  }

  signAccessToken(
    claims: Omit<TokenClaims, "iat" | "exp" | "jti">,
    ttlSeconds: number
  ): { token: string; expiresIn: number } {
    if (!claims.sub) {
      throw new Error("token subject is required");
    }
    const nowSec = Math.floor(this.nowFn().getTime() / 1000);
    const jti = randomHex(12);
    const payload: TokenClaims = {
      sub: claims.sub,
      usr: claims.usr,
      adm: claims.adm,
      ...(claims.did ? { did: claims.did } : {}),
      typ: claims.typ,
      iat: nowSec,
      exp: nowSec + ttlSeconds,
      jti,
    };

    const headerSeg = encodeBase64Url(
      Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" }), "utf8")
    );
    const payloadSeg = encodeBase64Url(
      Buffer.from(JSON.stringify(payload), "utf8")
    );
    const signingInput = `${headerSeg}.${payloadSeg}`;
    const sigSeg = encodeBase64Url(this.signBytes(signingInput));
    return {
      token: `${signingInput}.${sigSeg}`,
      expiresIn: ttlSeconds,
    };
  }

  verifyAccessToken(token: string): TokenVerifyResult<TokenClaims> {
    const parts = token.split(".");
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
      return { kind: "invalid" };
    }

    const sig = decodeBase64Url(parts[2]);
    if (!sig) {
      return { kind: "invalid" };
    }
    const signingInput = `${parts[0]}.${parts[1]}`;
    const expectedSig = this.signBytes(signingInput);
    if (!constantTimeBytesEqual(sig, expectedSig)) {
      return { kind: "invalid" };
    }

    const headerBytes = decodeBase64Url(parts[0]);
    const payloadBytes = decodeBase64Url(parts[1]);
    if (!headerBytes || !payloadBytes) {
      return { kind: "invalid" };
    }

    let hdr: JwtHeader;
    let rawClaims: Record<string, unknown>;
    try {
      hdr = JSON.parse(Buffer.from(headerBytes).toString("utf8")) as JwtHeader;
      const parsed: unknown = JSON.parse(
        Buffer.from(payloadBytes).toString("utf8")
      );
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        return { kind: "invalid" };
      }
      rawClaims = parsed as Record<string, unknown>;
    } catch {
      return { kind: "invalid" };
    }

    if (
      hdr.alg !== "HS256" ||
      (hdr.typ !== undefined && hdr.typ !== "" && hdr.typ !== "JWT")
    ) {
      return { kind: "invalid" };
    }

    const sub = rawClaims["sub"];
    const exp = rawClaims["exp"];
    if (
      typeof sub !== "string" ||
      sub === "" ||
      typeof exp !== "number" ||
      !Number.isFinite(exp) ||
      exp <= 0
    ) {
      return { kind: "invalid" };
    }

    const nowSec = Math.floor(this.nowFn().getTime() / 1000);
    if (nowSec >= exp) {
      return { kind: "expired" };
    }

    const rawTyp = rawClaims["typ"];
    if (rawTyp !== "web-admin" && rawTyp !== "macos" && rawTyp !== "windows") {
      return { kind: "invalid" };
    }

    const claims: TokenClaims = {
      sub,
      usr: typeof rawClaims["usr"] === "string" ? rawClaims["usr"] : "",
      adm: Boolean(rawClaims["adm"]),
      ...(typeof rawClaims["did"] === "string" && rawClaims["did"] !== ""
        ? { did: rawClaims["did"] }
        : {}),
      typ: rawTyp,
      iat: typeof rawClaims["iat"] === "number" ? rawClaims["iat"] : 0,
      exp,
      jti: typeof rawClaims["jti"] === "string" ? rawClaims["jti"] : "",
    };

    return { kind: "ok", value: claims };
  }

  generateRefreshToken(ttlSeconds: number, platform: AppReleasePlatform = "macos"): { token: string; hash: string } {
    const rnd = new Uint8Array(32);
    crypto.getRandomValues(rnd);
    const exp = Math.floor(this.nowFn().getTime() / 1000) + ttlSeconds;
    const prefix = platform === "windows" ? "ygr1-windows" : "ygr1";
    const body = `${prefix}.${exp}.${encodeBase64Url(rnd)}`;
    const sig = this.signBytes(`refresh:${body}`);
    const token = `${body}.${encodeBase64Url(sig)}`;
    return { token, hash: hashRefreshToken(token) };
  }

  validateRefreshToken(token: string): TokenVerifyResult<{ hash: string; platform: AppReleasePlatform }> {
    const parts = token.split(".");
    if (parts.length !== 4 || (parts[0] !== "ygr1" && parts[0] !== "ygr1-windows")) {
      return { kind: "invalid" };
    }
    const expStr = parts[1] ?? "";
    if (!/^\d+$/.test(expStr)) {
      return { kind: "invalid" };
    }
    const exp = Number(expStr);
    if (!Number.isSafeInteger(exp) || exp <= 0) {
      return { kind: "invalid" };
    }
    const randPart = parts[2] ?? "";
    if (randPart.length < 32) {
      return { kind: "invalid" };
    }
    const sig = decodeBase64Url(parts[3] ?? "");
    if (!sig) {
      return { kind: "invalid" };
    }
    const body = `${parts[0]}.${parts[1]}.${parts[2]}`;
    const expectedSig = this.signBytes(`refresh:${body}`);
    if (!constantTimeBytesEqual(sig, expectedSig)) {
      return { kind: "invalid" };
    }
    const nowSec = Math.floor(this.nowFn().getTime() / 1000);
    if (nowSec >= exp) {
      return { kind: "expired" };
    }
    return { kind: "ok", value: { hash: hashRefreshToken(token), platform: parts[0] === "ygr1-windows" ? "windows" : "macos" } };
  }
}
