import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import type { Context } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import { randomHex } from "../crypto.js";
import {
  APP_RELEASE_SELECT_COLS,
  CACHE_NS_APP_RELEASE,
  CACHE_TTL_APP_RELEASE_SEC,
  appReleaseToView,
  getActiveAppRelease,
  readActiveAppRelease,
  getCachedClientAppReleases,
  listAppReleases,
  pgCacheInvalidateNamespaces,
  writeAuditLog,
} from "../db.js";
import {
  TxAbortError,
  etagMatches,
  getBooleanField,
  getIntField,
  getStringField,
  jsonError,
  jsonOk,
  jsonOkWithEtag,
  readJsonObject,
  readResponseTextLimited,
  runDeferred,
  runTx,
  scheduleBackground,
} from "../http.js";
import {
  getWindowsAssets,
  parseWindowsAssets,
  windowsArchitectures,
  windowsChannelName,
  windowsChannelZip,
  windowsManifestName,
  windowsPackageName,
  type WindowsAssets,
} from "../windows-channel.js";
import { parseReleasePlatform } from "../validation.js";
import { validatePublicHttpUrl } from "../net-guard.js";
import type {
  AppReleasePlatform,
  AppReleaseRow,
  R2ReleaseBucket,
  R2ReleaseObject,
  WorkerEnv,
} from "../types.js";
import { authenticateAdmin, type RuntimeServices } from "./auth-client.js";

const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const RELEASE_ID_RE = /^[a-z0-9][a-z0-9_-]{3,63}$/;
const RELEASE_ASSET_FILENAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(?:dmg|zip|exe|msi)$/;
const PLATFORM_LABEL = { macos: "macOS", windows: "Windows" };
const WINDOWS_FILENAME = /(?:^|[._ -])(?:windows|win(?:32|64)?)(?:[._ -]|$)/i;
const MACOS_FILENAME = /(?:^|[._ -])(?:mac(?:os|osx)?|osx|darwin)(?:[._ -]|$)|\.app\.zip$/i;
const GITHUB_REPO_RE = /^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/;
const GITHUB_TAG_RE = /^[A-Za-z0-9._+-]{1,80}$/;
const DEFAULT_GITHUB_REPO = "winjayzwj/YG-VPN";
const GITHUB_API_ORIGIN = "https://api.github.com";
const GITHUB_USER_AGENT = "YG-VPN-Control-Plane/1.0";
const GITHUB_API_TIMEOUT_MS = 15_000;
const GITHUB_ASSET_DOWNLOAD_TIMEOUT_MS = 90_000;
const MAX_GITHUB_CHECKSUM_BYTES = 64 * 1024;
const MAX_GITHUB_ASSET_BYTES = 256 * 1024 * 1024;
const MAX_GITHUB_REDIRECTS = 3;
const MAX_RELEASE_NOTES_LEN = 4000;

interface GithubReleaseAssetRaw {
  id: number;
  name: string;
  size: number;
  content_type?: string;
  digest?: string | null;
  url: string;
  browser_download_url: string;
}

interface GithubReleaseRaw {
  tag_name: string;
  name?: string | null;
  body?: string | null;
  draft?: boolean;
  prerelease?: boolean;
  html_url?: string;
  published_at?: string | null;
  assets?: GithubReleaseAssetRaw[];
}

export interface GithubLatestReleaseCandidate {
  platform: AppReleasePlatform;
  repo: string;
  tagName: string;
  releaseName: string;
  htmlUrl: string;
  publishedAt: string | null;
  prerelease: boolean;
  version: string;
  build: number;
  downloadUrl: string;
  browserDownloadUrl: string;
  sha256: string;
  sha256Source: "digest" | "checksum_file" | "release_body" | "none";
  releaseNotes: string;
  asset: {
    id: number;
    name: string;
    size: number;
    contentType: string;
    apiUrl: string;
    r2Filename: string;
    r2Mirrored: boolean;
  };
  hasR2Bucket: boolean;
  hasGithubToken: boolean;
  alreadyPublished: boolean;
  existingReleaseId: string | null;
}

interface FixedLengthStreamCtor {
  new (expectedLength: number): TransformStream<Uint8Array, Uint8Array>;
}

export function normalizeReleaseVersion(raw: string): string | null {
  const cleaned = raw.trim().replace(/^[vV]/, "");
  if (!cleaned || cleaned.length > 32 || !SEMVER_RE.test(cleaned)) {
    return null;
  }
  return cleaned;
}

export function validateReleaseDownloadUrl(raw: string, platform: AppReleasePlatform = "macos"): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 1024) {
    return null;
  }
  const publicCheck = validatePublicHttpUrl(trimmed);
  if (!publicCheck.ok) {
    return null;
  }
  const parsed = publicCheck.url;
  if (parsed.protocol !== "https:") {
    return null;
  }
  try {
    const filename = decodeURIComponent(parsed.pathname.split("/").pop() ?? "");
    const wrongPlatform = platform === "windows"
      ? /\.(?:dmg|pkg)$/i.test(filename) || MACOS_FILENAME.test(filename)
      : /\.(?:exe|msi|msix|msixbundle)$/i.test(filename) || WINDOWS_FILENAME.test(filename);
    if (!parsed.hostname || wrongPlatform) {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

export function normalizeReleaseSha256(raw: string): string | null {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) {
    return "";
  }
  if (!SHA256_RE.test(trimmed)) {
    return null;
  }
  return trimmed;
}

export function normalizeGithubRepo(raw: string | undefined): string | null {
  const trimmed = (raw ?? "").trim() || DEFAULT_GITHUB_REPO;
  if (!GITHUB_REPO_RE.test(trimmed) || trimmed.includes("..")) {
    return null;
  }
  return trimmed;
}

export function buildMirroredAssetFilename(
  originalName: string,
  version: string,
  platform: AppReleasePlatform = "macos"
): string {
  const cleanName = originalName
    .trim()
    .replace(/[^A-Za-z0-9._-]/g, "-")
    .replace(/-+/g, "-");
  const ext = cleanName.split(".").pop()?.toLowerCase() ?? "";
  const stem = cleanName.slice(0, -(ext.length + 1));

  let candidate: string;
  if (stem.includes(version)) {
    candidate = `${stem}.${ext}`;
  } else if (/^YG-VPN-/i.test(stem)) {
    candidate = `YG-VPN-v${version}-${stem.slice("YG-VPN-".length)}.${ext}`;
  } else {
    candidate = `${stem}-v${version}.${ext}`;
  }

  candidate = candidate.replace(/-+/g, "-");
  if (platform === "windows" && !WINDOWS_FILENAME.test(candidate)) {
    candidate = `Windows-${candidate}`;
  }
  if (candidate.includes("..") || !RELEASE_ASSET_FILENAME_RE.test(candidate)) {
    const suffix = platform === "macos" ? "macOS-arm64" : "Windows";
    candidate = `YG-VPN-v${version}-${suffix}.${ext}`;
  }
  return candidate;
}

export function extractSha256FromDigest(
  digest: string | null | undefined
): string {
  const trimmed = (digest ?? "").trim().toLowerCase();
  const match = /^sha256:([0-9a-f]{64})$/.exec(trimmed);
  return match?.[1] ?? "";
}

export function extractSha256FromText(
  text: string | null | undefined,
  assetName: string
): string {
  if (!text) {
    return "";
  }
  const escapedName = assetName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const lines = text.split(/\r?\n/);
  const nameRe = new RegExp(`(?:^|[\\s\`*|/])${escapedName}(?:[\\s\`*|]|$)`, "i");
  for (const line of lines) {
    if (!nameRe.test(line)) {
      continue;
    }
    const hexMatch = /\b([0-9a-fA-F]{64})\b/.exec(line);
    if (hexMatch?.[1]) {
      return hexMatch[1].toLowerCase();
    }
  }
  return "";
}

export function extractBuildNumberFromRelease(
  releaseName: string,
  releaseBody: string
): number | null {
  const sources = [releaseName, releaseBody];
  for (const src of sources) {
    if (!src) continue;
    const match = /\bBuild\s*#?\s*(\d{1,6})\b/i.exec(src);
    if (match?.[1]) {
      const parsed = Number.parseInt(match[1], 10);
      if (Number.isInteger(parsed) && parsed >= 1 && parsed <= 999_999) {
        return parsed;
      }
    }
  }
  return null;
}

export function extractCleanReleaseNotes(
  body: string | null | undefined,
  fallbackTitle: string
): string {
  const raw = (body ?? "").replace(/\r\n/g, "\n").trim();
  if (!raw) {
    return fallbackTitle.trim().slice(0, MAX_RELEASE_NOTES_LEN);
  }

  // Strip noisy checksum tables / installation boilerplate sections if structured headings exist.
  const lines = raw.split("\n");
  const kept: string[] = [];
  let skippingSection = false;
  for (const line of lines) {
    const headingMatch = /^#{2,4}\s+(.+?)\s*$/.exec(line.trim());
    if (headingMatch?.[1]) {
      const title = headingMatch[1].trim();
      skippingSection =
        /^(发版文件|完整性校验|安装与使用|校验|checksums?)/i.test(title);
      if (skippingSection) {
        continue;
      }
    }
    if (!skippingSection) {
      kept.push(line);
    }
  }

  const cleaned = kept.join("\n").replace(/\n{3,}/g, "\n\n").trim();
  const finalText = cleaned || raw;
  return finalText.length > MAX_RELEASE_NOTES_LEN
    ? `${finalText.slice(0, MAX_RELEASE_NOTES_LEN - 1).trimEnd()}…`
    : finalText;
}

function selectReleaseAsset(assets: readonly GithubReleaseAssetRaw[], platform: AppReleasePlatform) {
  function score(asset: GithubReleaseAssetRaw): number {
    const name = asset?.name?.toLowerCase();
    if (!name || !asset.url || !asset.browser_download_url ||
        /(?:^|[._ -])(?:channel|dsym|pdb|symbols?|debug|uninstall(?:er)?|linux)(?:[._ -]|$)/.test(name)) return 0;
    if (platform === "windows") {
      if (MACOS_FILENAME.test(name)) return 0;
      if (name.endsWith(".msi")) return 100;
      if (name.endsWith(".exe")) return 90;
      return name.endsWith(".zip") && WINDOWS_FILENAME.test(name) ? 40 : 0;
    }
    if (WINDOWS_FILENAME.test(name)) return 0;
    if (name.endsWith(".dmg")) return 100;
    if (name.endsWith(".app.zip")) return 60;
    return name.endsWith(".zip") && MACOS_FILENAME.test(name) ? 40 : 0;
  }
  return assets.map(asset => ({ asset, rank: score(asset) }))
    .filter(entry => entry.rank > 0)
    .sort((a, b) => {
      const preferredArch = platform === "macos" ? /universal|arm64|apple/i : /x64|amd64|x86_64/i;
      return b.rank - a.rank || Number(preferredArch.test(b.asset.name)) - Number(preferredArch.test(a.asset.name));
    })[0]?.asset;
}

function releaseContentType(filename: string): string {
  if (/\.dmg$/i.test(filename)) return "application/x-apple-diskimage";
  if (/\.zip$/i.test(filename)) return "application/zip";
  return "application/octet-stream";
}

function buildGithubHeaders(
  token: string | undefined,
  accept: string
): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: accept,
    "User-Agent": GITHUB_USER_AGENT,
    "X-GitHub-Api-Version": "2022-11-28",
  };
  const cleanToken = (token ?? "").trim();
  if (cleanToken) {
    headers["Authorization"] = `Bearer ${cleanToken}`;
  }
  return headers;
}

async function fetchWithTimeout(
  fetchFn: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchFn(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function getRequestOrigin(c: Context<{ Bindings: WorkerEnv }>): string {
  try {
    return `https://${new URL(c.req.url).host}`;
  } catch {
    return "https://vpn.zelya.ai";
  }
}

interface ParsedReleaseOverrides {
  version?: string;
  build?: number;
  downloadUrl?: string;
  sha256?: string;
  releaseNotes?: string;
  forceUpdate?: boolean;
  isActive?: boolean;
}

function parseReleaseOverrides(
  req: Record<string, unknown>,
  platform: AppReleasePlatform,
  opts: { strictBooleans?: boolean; validateDownloadUrl?: boolean } = {}
): { ok: true; value: ParsedReleaseOverrides } | { ok: false; error: string } {
  const out: ParsedReleaseOverrides = {};
  if (req["version"] !== undefined) {
    const v = normalizeReleaseVersion(getStringField(req, "version") ?? "");
    if (!v) return { ok: false, error: "版本号格式无效，请使用三段语义化版本（例如 1.0.3）" };
    out.version = v;
  }
  if (req["build"] !== undefined) {
    const b = getIntField(req, "build");
    if (b === undefined || b < 1 || b > 999_999) {
      return { ok: false, error: "Build 号须为 1 ~ 999999 的整数" };
    }
    out.build = b;
  }
  if (opts.validateDownloadUrl && req["downloadUrl"] !== undefined) {
    const u = validateReleaseDownloadUrl(getStringField(req, "downloadUrl") ?? "", platform);
    if (!u) return { ok: false, error: "请填写所选平台安装包的 HTTPS 下载地址" };
    out.downloadUrl = u;
  }
  if (req["sha256"] !== undefined) {
    const s = normalizeReleaseSha256(getStringField(req, "sha256") ?? "");
    if (s === null) {
      return { ok: false, error: "SHA-256 校验值格式无效，应为 64 位十六进制字符串或留空" };
    }
    out.sha256 = s;
  }
  if (req["releaseNotes"] !== undefined) {
    const notes = (getStringField(req, "releaseNotes") ?? "").trim();
    if (notes.length > MAX_RELEASE_NOTES_LEN) {
      return { ok: false, error: `更新说明不能超过 ${MAX_RELEASE_NOTES_LEN} 个字符` };
    }
    out.releaseNotes = notes;
  }
  if (opts.strictBooleans) {
    if (req["forceUpdate"] !== undefined) {
      const f = getBooleanField(req, "forceUpdate");
      if (f === undefined) return { ok: false, error: "forceUpdate 必须为布尔值" };
      out.forceUpdate = f;
    }
    if (req["isActive"] !== undefined) {
      const a = getBooleanField(req, "isActive");
      if (a === undefined) return { ok: false, error: "isActive 必须为布尔值" };
      out.isActive = a;
    }
  }
  return { ok: true, value: out };
}

async function fetchGithubAssetFollowingRedirects(
  fetchFn: typeof fetch,
  assetApiUrl: string,
  token: string | undefined,
  timeoutMs: number
): Promise<
  { ok: true; response: Response } | { ok: false; status: ContentfulStatusCode; error: string }
> {
  let parsedStart: URL;
  try {
    parsedStart = new URL(assetApiUrl);
  } catch {
    return { ok: false, status: 502, error: "GitHub 资产下载地址无效" };
  }
  if (
    parsedStart.protocol !== "https:" ||
    parsedStart.hostname.toLowerCase() !== "api.github.com"
  ) {
    return { ok: false, status: 502, error: "GitHub 资产 API 域名不受信任" };
  }

  let currentUrl = parsedStart.toString();
  let sendAuth = true;

  for (let hop = 0; hop <= MAX_GITHUB_REDIRECTS; hop++) {
    let res: Response;
    try {
      res = await fetchWithTimeout(
        fetchFn,
        currentUrl,
        {
          method: "GET",
          headers: sendAuth
            ? buildGithubHeaders(token, "application/octet-stream")
            : { "User-Agent": GITHUB_USER_AGENT },
          redirect: "manual",
        },
        timeoutMs
      );
    } catch {
      return { ok: false, status: 502, error: "下载 GitHub 安装包超时或连接失败" };
    }

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get("location")?.trim() ?? "";
      await res.body?.cancel().catch(() => {});
      if (!location || hop === MAX_GITHUB_REDIRECTS) {
        return { ok: false, status: 502, error: "GitHub 安装包跳转地址异常" };
      }
      let nextUrl: URL;
      try {
        nextUrl = new URL(location, currentUrl);
      } catch {
        return { ok: false, status: 502, error: "GitHub 安装包跳转链接无效" };
      }
      if (nextUrl.protocol !== "https:") {
        return { ok: false, status: 502, error: "GitHub 安装包跳转仅允许 HTTPS" };
      }
      const checked = validatePublicHttpUrl(nextUrl.toString());
      if (!checked.ok) {
        return { ok: false, status: 502, error: "GitHub 安装包跳转目标地址不安全" };
      }
      currentUrl = checked.url.toString();
      // Never forward GitHub Authorization header to signed S3/CDN download URLs.
      sendAuth = false;
      continue;
    }

    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      return {
        ok: false,
        status: 502,
        error: `下载 GitHub 资产失败（HTTP ${res.status}）`,
      };
    }

    return { ok: true, response: res };
  }

  return { ok: false, status: 502, error: "GitHub 资产重定向次数过多" };
}

async function fetchGithubReleaseCandidate(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices,
  platform: AppReleasePlatform,
  requestedTag?: string
): Promise<
  | { ok: true; candidate: GithubLatestReleaseCandidate; assets: GithubReleaseAssetRaw[] }
  | { ok: false; status: ContentfulStatusCode; code: string; error: string }
> {
  const repo = normalizeGithubRepo(c.env.GITHUB_REPO);
  if (!repo) {
    return {
      ok: false,
      status: 500,
      code: "internal_error",
      error: "GITHUB_REPO 环境变量格式无效（应为 owner/repo）",
    };
  }

  const cleanTag = (requestedTag ?? "").trim();
  if (cleanTag && !GITHUB_TAG_RE.test(cleanTag)) {
    return {
      ok: false,
      status: 400,
      code: "bad_request",
      error: "无效的 GitHub Release Tag 格式",
    };
  }

  const token = (c.env.GITHUB_TOKEN ?? "").trim();
  const headers = buildGithubHeaders(token, "application/vnd.github+json");
  const fetchFn = services.fetchGithub;

  let release: GithubReleaseRaw | null = null;
  const primaryUrl = cleanTag
    ? `${GITHUB_API_ORIGIN}/repos/${repo}/releases/tags/${encodeURIComponent(cleanTag)}`
    : `${GITHUB_API_ORIGIN}/repos/${repo}/releases/latest`;

  let status: number;
  const get = (url: string) => fetchWithTimeout(fetchFn, url, { method: "GET", headers }, GITHUB_API_TIMEOUT_MS);
  try {
    // A repository-wide latest may be an older mixed macOS release even when a
    // newer Windows-only tag exists. Read the release list first for Windows.
    const primary = platform === "windows" && !cleanTag ? null : await get(primaryUrl);
    status = primary?.status ?? 200;
    if (primary?.ok) release = await primary.json() as GithubReleaseRaw;
    else await primary?.body?.cancel();

    // Clients can ship under different tags. Keep an explicit tag pinned to its own assets.
    if (!cleanTag && (!primary || status === 404 || (primary.ok && !selectReleaseAsset(release?.assets ?? [], platform)))) {
      release = null;
      let prerelease: GithubReleaseRaw | null = null;
      for (let page = 1; ; page++) {
        const response = await get(`${GITHUB_API_ORIGIN}/repos/${repo}/releases?per_page=100&page=${page}`);
        if (!response.ok) {
          status = response.status;
          await response.body?.cancel();
          break;
        }
        const entries = await response.json() as GithubReleaseRaw[];
        for (const entry of entries) {
          if (entry.draft || !selectReleaseAsset(entry.assets ?? [], platform)) continue;
          if (!entry.prerelease) {
            release = entry;
            break;
          }
          if (platform === "macos" && primary?.status === 404) prerelease ??= entry;
        }
        status = 200;
        if (release || !response.headers.get("link")?.includes('rel="next"')) {
          release ??= prerelease;
          break;
        }
      }
    }
  } catch {
    return { ok: false, status: 502, code: "bad_gateway", error: "读取 GitHub Releases 失败，请稍后重试" };
  }

  if (status < 200 || status >= 300) {
    if ([401, 403, 404].includes(status) && !token) {
      return { ok: false, status: 400, code: "github_token_required",
        error: `无法访问 ${repo} 的 GitHub Releases（HTTP ${status}）。私有仓库需要具有 Contents: Read 权限的 GITHUB_TOKEN。` };
    }
    if (status === 401 || status === 403) {
      return { ok: false, status: 502, code: "github_auth_failed", error: `GitHub Token 鉴权失败或额度受限（HTTP ${status}）` };
    }
    if (status === 404) {
      return { ok: false, status: 404, code: "not_found", error: `在 ${repo} 中未找到 Release ${cleanTag}`.trim() };
    }
    return { ok: false, status: 502, code: "bad_gateway", error: `拉取 GitHub Releases 失败（HTTP ${status}）` };
  }

  if (!release || release.draft) {
    return { ok: false, status: 404, code: "not_found", error: `GitHub 中没有已发布的 ${PLATFORM_LABEL[platform]} 安装包` };
  }

  if (typeof release.tag_name !== "string") {
    return {
      ok: false,
      status: 502,
      code: "bad_gateway",
      error: "GitHub Release 数据缺少版本号标签",
    };
  }

  const version =
    normalizeReleaseVersion(release.tag_name.replace(/^(?:windows|macos)[-_]/i, "")) ??
    normalizeReleaseVersion(release.name ?? "");
  if (!version) {
    return {
      ok: false,
      status: 400,
      code: "bad_request",
      error: `GitHub 最新标签「${release.tag_name}」不是有效的语义化版本号（例如 v1.0.3）`,
    };
  }

  const assets = Array.isArray(release.assets) ? release.assets : [];
  const pkgAsset = selectReleaseAsset(assets, platform);
  if (!pkgAsset) {
    return {
      ok: false,
      status: 400,
      code: "bad_request",
      error: `GitHub Release ${release.tag_name} 中未找到 ${PLATFORM_LABEL[platform]} 安装包`,
    };
  }

  let sha256 = extractSha256FromDigest(pkgAsset.digest);
  let sha256Source: GithubLatestReleaseCandidate["sha256Source"] = sha256
    ? "digest"
    : "none";

  if (!sha256) {
    const checksumAsset = assets.find(
      (a) =>
        a &&
        typeof a.name === "string" &&
        /(?:sha256sums|checksums|\.sha256)/i.test(a.name) &&
        Number(a.size || 0) <= MAX_GITHUB_CHECKSUM_BYTES
    );
    if (checksumAsset?.url) {
      const sumFetch = await fetchGithubAssetFollowingRedirects(
        fetchFn,
        checksumAsset.url,
        token,
        GITHUB_API_TIMEOUT_MS
      );
      if (sumFetch.ok) {
        const readRes = await readResponseTextLimited(
          sumFetch.response,
          MAX_GITHUB_CHECKSUM_BYTES,
          { tooLarge: "校验文件过大", ioError: "读取校验文件失败" }
        );
        if (readRes.ok) {
          const parsedSum = extractSha256FromText(readRes.text, pkgAsset.name);
          if (parsedSum) {
            sha256 = parsedSum;
            sha256Source = "checksum_file";
          }
        }
      }
    }
  }

  if (!sha256) {
    const bodySum = extractSha256FromText(release.body, pkgAsset.name);
    if (bodySum) {
      sha256 = bodySum;
      sha256Source = "release_body";
    }
  }

  const db = services.getDb();
  const existingReleases = await listAppReleases(db, platform, 30);
  const existingSameVersion =
    existingReleases.find((r) => r.version === version) ?? null;
  const maxExistingBuild = existingReleases.reduce(
    (max, r) => Math.max(max, Number(r.build) || 0),
    0
  );

  const parsedBuild = extractBuildNumberFromRelease(
    release.name ?? "",
    release.body ?? ""
  );
  const recommendedBuild =
    parsedBuild ??
    (existingSameVersion
      ? Math.max(1, Number(existingSameVersion.build) || 1)
      : Math.max(1, maxExistingBuild + 1));

  const r2Filename = buildMirroredAssetFilename(pkgAsset.name, version, platform);
  const bucket = c.env.RELEASES_BUCKET;
  let r2Mirrored = false;
  if (bucket) {
    try {
      const headObj = await bucket.head(r2Filename);
      if (headObj && headObj.size > 0) {
        const metaSha = (headObj.customMetadata?.sha256 ?? "").toLowerCase();
        const sizeMatches =
          !pkgAsset.size || headObj.size === Number(pkgAsset.size);
        const shaMatches = !sha256 || !metaSha || metaSha === sha256;
        r2Mirrored = sizeMatches && shaMatches;
      }
    } catch {
      r2Mirrored = false;
    }
  }

  const origin = getRequestOrigin(c);
  const downloadUrl = bucket
    ? `${origin}/api/v1/client/release/download/${r2Filename}`
    : pkgAsset.browser_download_url;

  const contentType = releaseContentType(pkgAsset.name);

  return {
    ok: true,
    assets,
    candidate: {
      platform,
      repo,
      tagName: release.tag_name,
      releaseName: (release.name ?? "").trim() || `YG VPN ${release.tag_name}`,
      htmlUrl:
        release.html_url ||
        `https://github.com/${repo}/releases/tag/${encodeURIComponent(release.tag_name)}`,
      publishedAt: release.published_at ?? null,
      prerelease: Boolean(release.prerelease),
      version,
      build: recommendedBuild,
      downloadUrl,
      browserDownloadUrl: pkgAsset.browser_download_url,
      sha256,
      sha256Source,
      releaseNotes: extractCleanReleaseNotes(
        release.body,
        (release.name ?? "").trim() || `YG VPN v${version}`
      ),
      asset: {
        id: Number(pkgAsset.id) || 0,
        name: pkgAsset.name,
        size: Math.max(0, Number(pkgAsset.size) || 0),
        contentType,
        apiUrl: pkgAsset.url,
        r2Filename,
        r2Mirrored,
      },
      hasR2Bucket: Boolean(bucket),
      hasGithubToken: Boolean(token),
      alreadyPublished: Boolean(existingSameVersion),
      existingReleaseId: existingSameVersion?.id ?? null,
    },
  };
}

async function mirrorGithubAssetToR2(
  bucket: R2ReleaseBucket,
  fetchFn: typeof fetch,
  candidate: Pick<GithubLatestReleaseCandidate, "asset" | "sha256" | "version" | "tagName">,
  token: string | undefined,
  forceMirror: boolean,
  createOnly = false
): Promise<
  | { ok: true; reusedR2Cache: boolean; r2Key: string }
  | { ok: false; status: ContentfulStatusCode; error: string }
> {
  const { asset, sha256, version, tagName } = candidate;
  if (asset.size > MAX_GITHUB_ASSET_BYTES) {
    return {
      ok: false,
      status: 400,
      error: "GitHub 安装包体积超过 256 MB 上限",
    };
  }

  if (!forceMirror && asset.r2Mirrored) {
    return { ok: true, reusedR2Cache: true, r2Key: asset.r2Filename };
  }

  const dl = await fetchGithubAssetFollowingRedirects(
    fetchFn,
    asset.apiUrl,
    token,
    GITHUB_ASSET_DOWNLOAD_TIMEOUT_MS
  );
  if (!dl.ok) {
    return dl;
  }

  const res = dl.response;
  const contentLengthRaw = Number(res.headers.get("content-length") ?? "");
  const headerLength =
    Number.isSafeInteger(contentLengthRaw) && contentLengthRaw > 0
      ? contentLengthRaw
      : null;

  if (headerLength !== null && headerLength > MAX_GITHUB_ASSET_BYTES) {
    await res.body?.cancel().catch(() => {});
    return {
      ok: false,
      status: 400,
      error: "GitHub 安装包响应体积超过 256 MB 上限",
    };
  }

  if (asset.size > 0 && headerLength && headerLength !== asset.size) {
    await res.body?.cancel().catch(() => {});
    return { ok: false, status: 502, error: "GitHub 安装包大小与发布清单不一致" };
  }
  if (!res.body) {
    return { ok: false, status: 502, error: "GitHub 安装包响应体为空" };
  }

  const putOptions = {
    ...(sha256 && { sha256 }),
    ...(createOnly && { onlyIf: new Headers({ "If-None-Match": "*" }) }),
    httpMetadata: { contentType: asset.contentType },
    customMetadata: {
      sha256,
      version,
      tagName,
      assetName: asset.name,
    },
  };

  try {
    const FixedLengthStreamImpl = (
      globalThis as unknown as { FixedLengthStream?: FixedLengthStreamCtor }
    ).FixedLengthStream;

    let stored;
    if (
      headerLength === null &&
      asset.size > 0 &&
      typeof FixedLengthStreamImpl === "function"
    ) {
      const fixed = new FixedLengthStreamImpl(asset.size);
      [, stored] = await Promise.all([
        res.body.pipeTo(fixed.writable),
        bucket.put(asset.r2Filename, fixed.readable, putOptions),
      ]);
    } else {
      stored = await bucket.put(asset.r2Filename, res.body, putOptions);
    }
    if (!stored) return { ok: false, status: 409, error: "安装包已在另一发布请求中写入，请重试" };
    return { ok: true, reusedR2Cache: false, r2Key: asset.r2Filename };
  } catch {
    await res.body.cancel().catch(() => {});
    return {
      ok: false,
      status: 502,
      error: "将 GitHub 安装包同步至 R2 分发存储失败",
    };
  }
}

// Legacy objects uploaded without an R2 checksum must be verified before reuse.
async function windowsPackageAlreadyStored(bucket: R2ReleaseBucket, pkg: GithubReleaseAssetRaw, sha256: string): Promise<boolean> {
  const stored = await bucket.head(pkg.name);
  if (!stored) return false;
  const conflict = `已分发的 Windows 更新包与 GitHub 不匹配，请使用新版本号：${pkg.name}`;
  if (stored.size !== pkg.size) throw new Error(conflict);
  let digest = stored.checksums?.sha256 && Buffer.from(stored.checksums.sha256).toString("hex");
  if (!digest) {
    const object = await bucket.get(pkg.name);
    if (!object?.body) throw new Error("读取现有 Windows 更新包失败");
    const hash = createHash("sha256");
    for await (const chunk of object.body) hash.update(chunk);
    digest = hash.digest("hex");
  }
  if (digest !== sha256) throw new Error(conflict);
  return true;
}

async function mirrorWindowsChannel(
  bucket: R2ReleaseBucket,
  fetchFn: typeof fetch,
  candidate: GithubLatestReleaseCandidate,
  files: GithubReleaseAssetRaw[],
  token: string | undefined
): Promise<void> {
  const { version, tagName } = candidate;
  const byName = new Map(files.map(file => [file.name, file]));
  const assets = {} as WindowsAssets;
  const packages: GithubReleaseAssetRaw[] = [];
  for (const arch of windowsArchitectures) {
    const exe = byName.get(`YG-VPN-Windows-${arch}-Setup.exe`);
    const pkg = byName.get(windowsPackageName(version, arch));
    const sha256 = extractSha256FromDigest(exe?.digest);
    if (!exe || !pkg || !sha256 || !extractSha256FromDigest(pkg.digest)) {
      throw new Error(`GitHub 标签 ${tagName} 缺少 ${arch} 安装包、更新 ZIP 或 SHA-256`);
    }
    assets[arch] = { size: exe.size, sha256 };
    packages.push(pkg);
  }
  // Older releases publish the two Setup assets with GitHub digests and update ZIPs
  // without a separate JSON. Their sizes and hashes are the same updater contract.
  const manifestName = windowsManifestName(version);
  let manifest = JSON.stringify({ platform: "windows", version, assets });
  const published = byName.get(manifestName);
  if (published) {
    const result = await fetchGithubAssetFollowingRedirects(fetchFn, published.url, token, GITHUB_API_TIMEOUT_MS);
    if (!result.ok) throw new Error(result.error);
    const data = await readResponseTextLimited(result.response, 65535, { tooLarge: "Windows 安装清单过大", ioError: "读取 Windows 安装清单失败" });
    if (!data.ok) throw new Error(data.error);
    if (createHash("sha256").update(data.text).digest("hex") !== extractSha256FromDigest(published.digest)) {
      throw new Error("GitHub Windows 安装清单 SHA-256 不匹配");
    }
    manifest = data.text;
  }
  const declared = parseWindowsAssets(manifest, version);
  for (const arch of windowsArchitectures) {
    if (assets[arch].size !== declared[arch].size || assets[arch].sha256 !== declared[arch].sha256) {
      throw new Error(`GitHub ${arch} 安装包与 Windows 安装清单不匹配`);
    }
  }
  for (const pkg of packages) {
    const sha256 = extractSha256FromDigest(pkg.digest);
    if (await windowsPackageAlreadyStored(bucket, pkg, sha256)) continue;
    const mirror = await mirrorGithubAssetToR2(bucket, fetchFn, {
      version, tagName, sha256, asset: {
        id: pkg.id, name: pkg.name, size: pkg.size, apiUrl: pkg.url,
        r2Filename: pkg.name, contentType: "application/zip", r2Mirrored: false,
      },
    }, token, false, true);
    if (!mirror.ok) throw new Error(mirror.error);
  }
  const saved = await bucket.put(manifestName, manifest, {
    httpMetadata: { contentType: "application/json" }, onlyIf: new Headers({ "If-None-Match": "*" }),
  });
  if (!saved) {
    const existing = await getWindowsAssets(bucket, version);
    if (windowsArchitectures.some(arch => existing[arch].sha256 !== declared[arch].sha256 || existing[arch].size !== declared[arch].size)) {
      throw new Error("该版本已存在其他安装清单，请使用新版本号");
    }
  }
}

async function insertAppReleaseRecord(
  services: RuntimeServices,
  admin: { id: string; username: string },
  params: {
    platform: AppReleasePlatform;
    version: string;
    build: number;
    downloadUrl: string;
    sha256: string;
    releaseNotes: string;
    forceUpdate: boolean;
    isActive: boolean;
    auditExtra?: Record<string, unknown>;
  }
): Promise<AppReleaseRow> {
  const id = `rel_${randomHex(8)}`;
  const db = services.getDb();

  const inserted = await db.withTransaction(async (tx) => {
    if (params.isActive) {
      await tx.query("LOCK TABLE app_releases IN SHARE ROW EXCLUSIVE MODE");
      await tx.query(
        `UPDATE app_releases SET is_active = FALSE, updated_at = NOW() WHERE platform = $1 AND is_active = TRUE`,
        [params.platform]
      );
    }

    const res = await tx.query<AppReleaseRow>(
      `INSERT INTO app_releases (id, platform, version, build, download_url, sha256, release_notes, force_update, is_active, published_by)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
       RETURNING ${APP_RELEASE_SELECT_COLS}`,
      [
        id,
        params.platform,
        params.version,
        params.build,
        params.downloadUrl,
        params.sha256,
        params.releaseNotes,
        params.forceUpdate,
        params.isActive,
        admin.username,
      ]
    );
    const row = res.rows[0];
    if (!row) {
      throw new Error("insert app_release failed");
    }

    return row;
  });

  await writeAuditLog(db, {
    actorUserId: admin.id,
    actorType: "admin",
    actorName: admin.username,
    action: "admin.release_published",
    targetType: "release",
    targetId: inserted.id,
    detail: {
      platform: params.platform,
      version: params.version,
      build: params.build,
      forceUpdate: params.forceUpdate,
      isActive: params.isActive,
      hasSha256: params.sha256.length === 64,
      ...(params.auditExtra ?? {}),
    },
  });

  await pgCacheInvalidateNamespaces(db, [CACHE_NS_APP_RELEASE]);
  return inserted;
}

export async function handleClientGetRelease(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const platform = parseReleasePlatform(c.req.query("platform"));
  if (!platform) {
    return jsonError(c, 400, "bad_request", "平台须为 macos 或 windows");
  }

  return serveWithEdgeCache(c, releaseEdgeKeys(c, platform)[0], async () => {
    const db = services.getDb();
    try {
      const { release, cacheHit } = await getActiveAppRelease(db, platform, (t) =>
        runDeferred(c, t)
      );
      c.header("X-YG-Cache", cacheHit ? "HIT" : "MISS");
      return jsonOkWithEtag(c, { platform, latestRelease: release });
    } catch {
      return jsonError(c, 500, "internal_error", "查询客户端最新版本失败");
    }
  });
}

export async function handleClientListReleases(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const platform = parseReleasePlatform(c.req.query("platform"));
  if (!platform) {
    return jsonError(c, 400, "bad_request", "平台须为 macos 或 windows");
  }

  const rawLimit = (c.req.query("limit") ?? "").trim();
  let limit = 30;
  if (rawLimit) {
    const parsed = Number.parseInt(rawLimit, 10);
    if (!Number.isFinite(parsed) || parsed < 1) {
      return jsonError(c, 400, "bad_request", "limit 参数无效");
    }
    limit = Math.min(50, parsed);
  }

  const build = async (): Promise<Response> => {
    const db = services.getDb();
    try {
      const { latestRelease, releases, cacheHit } =
        await getCachedClientAppReleases(db, platform, limit, (t) => runDeferred(c, t));
      c.header("X-YG-Cache", cacheHit ? "HIT" : "MISS");
      return jsonOkWithEtag(c, { platform, latestRelease, releases });
    } catch {
      return jsonError(c, 500, "internal_error", "查询客户端版本日志失败");
    }
  };
  // Only the default page is edge-cached so publish-time purge covers every cached key.
  return limit === 30 ? serveWithEdgeCache(c, releaseEdgeKeys(c, platform)[1], build) : build();
}

// shortcut: Cache API is per-colo and a no-op on *.workers.dev; purge only hits the admin's colo,
// other colos converge within CACHE_TTL_APP_RELEASE_SEC. Bind a custom domain to activate.
function edgeCache(): Cache | undefined {
  return typeof caches !== "undefined" ? caches.default : undefined;
}

function releaseEdgeKeys(
  c: Context<{ Bindings: WorkerEnv }>,
  platform: AppReleasePlatform
): [string, string] {
  const origin = getRequestOrigin(c);
  return [
    `${origin}/api/v1/client/release?platform=${platform}`,
    `${origin}/api/v1/client/releases?platform=${platform}&limit=30`,
  ];
}

async function serveWithEdgeCache(
  c: Context<{ Bindings: WorkerEnv }>,
  key: string,
  build: () => Promise<Response>
): Promise<Response> {
  const edge = edgeCache();
  const hit = edge ? await edge.match(key).catch(() => undefined) : undefined;
  if (hit) {
    const etag = hit.headers.get("ETag") ?? "";
    if (etagMatches(c.req.header("If-None-Match"), etag)) {
      await hit.body?.cancel().catch(() => {});
      return new Response(null, { status: 304, headers: { ETag: etag, "Cache-Control": "no-store" } });
    }
    const out = new Response(hit.body, hit);
    out.headers.set("Cache-Control", "no-store");
    out.headers.set("X-YG-Cache", "EDGE");
    return out;
  }
  const res = await build();
  if (edge && res.status === 200) {
    // Strip Vary/Set-Cookie/CORS headers because Cloudflare Cache API skips responses with Vary: Origin.
    const cacheHeaders = new Headers();
    cacheHeaders.set("Content-Type", res.headers.get("Content-Type") || "application/json; charset=utf-8");
    const etag = res.headers.get("ETag");
    if (etag) cacheHeaders.set("ETag", etag);
    cacheHeaders.set("Cache-Control", `public, max-age=${CACHE_TTL_APP_RELEASE_SEC}`);
    const copy = new Response(res.clone().body, { status: 200, headers: cacheHeaders });
    scheduleBackground(c, edge.put(key, copy));
  }
  return res;
}

async function purgeReleaseEdgeCache(
  c: Context<{ Bindings: WorkerEnv }>,
  platform: AppReleasePlatform
): Promise<void> {
  const edge = edgeCache();
  if (edge) {
    await Promise.all(releaseEdgeKeys(c, platform).map((k) => edge.delete(k).catch(() => false)));
  }
}

export async function handleClientDownloadReleaseAsset(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const filename = (c.req.param("filename") ?? "").trim();
  if (
    !filename ||
    filename.includes("..") ||
    !RELEASE_ASSET_FILENAME_RE.test(filename)
  ) {
    return jsonError(c, 400, "bad_request", "无效的安装包文件名");
  }

  const bucket = c.env.RELEASES_BUCKET;
  if (!bucket) {
    return jsonError(c, 404, "not_found", "未配置安装包分发存储");
  }

  try {
    const isHead = c.req.method.toUpperCase() === "HEAD";
    if (filename === windowsChannelName) {
      c.header("CDN-Cache-Control", "no-store");
      const release = await readActiveAppRelease(services.getDb(), "windows");
      try {
        const zip = await windowsChannelZip(bucket, release);
        return new Response(isHead ? null : zip, { headers: {
          "Content-Type": "application/zip",
          "Content-Length": String(zip.length),
          "Content-Disposition": `attachment; filename="${filename}"`,
          "Cache-Control": "no-store",
          "CDN-Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        } });
      } catch {
        return jsonError(c, 503, "release_unavailable", "当前 Windows 版本尚无有效的双架构安装清单");
      }
    }
    const rangeHeader = isHead ? undefined : c.req.header("Range");
    let obj: R2ReleaseObject | null;
    try {
      obj = isHead
        ? await bucket.head(filename)
        : await bucket.get(filename, rangeHeader ? { range: c.req.raw.headers } : undefined);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (rangeHeader && /range|416|unsatisfiable|invalid/i.test(msg)) {
        return jsonError(c, 416, "range_not_satisfiable", "请求的字节范围无效");
      }
      throw err;
    }
    if (!obj) {
      return jsonError(c, 404, "not_found", "安装包文件不存在");
    }

    const etag = obj.httpEtag || obj.etag || "";
    const isMutableChannel = /-Channel\.zip$/i.test(filename);
    const cacheControl = isMutableChannel ? "no-store" : "public, max-age=31536000, immutable";
    if (etagMatches(c.req.header("If-None-Match"), etag)) {
      await obj.body?.cancel().catch(() => {});
      return new Response(null, { status: 304, headers: { ETag: etag, "Cache-Control": cacheControl } });
    }
    if (!isHead && !obj.body) {
      return jsonError(c, 404, "not_found", "安装包文件不存在");
    }

    const headers = new Headers();
    headers.set("Content-Type", obj.httpMetadata?.contentType || releaseContentType(filename));
    headers.set("Content-Length", String(obj.size));
    headers.set("Accept-Ranges", "bytes");
    if (etag) {
      headers.set("ETag", etag);
    }
    headers.set("Content-Disposition", `attachment; filename="${filename}"`);
    headers.set("Cache-Control", cacheControl);
    if (isMutableChannel) {
      headers.set("CDN-Cache-Control", "no-store");
    }
    headers.set("X-Content-Type-Options", "nosniff");

    let status = 200;
    const r = obj.range;
    if (rangeHeader && r) {
      const offset = r.suffix !== undefined ? Math.max(0, obj.size - r.suffix) : (r.offset ?? 0);
      const length = r.suffix !== undefined ? obj.size - offset : (r.length ?? obj.size - offset);
      if (obj.size <= 0 || offset < 0 || offset >= obj.size || length <= 0) {
        await obj.body?.cancel().catch(() => {});
        return new Response(
          JSON.stringify({ error: { code: "range_not_satisfiable", message: "请求的字节范围无效" } }),
          {
            status: 416,
            headers: {
              "Content-Type": "application/json; charset=utf-8",
              "Content-Range": `bytes */${obj.size}`,
              "Cache-Control": "no-store",
            },
          }
        );
      }
      status = 206;
      headers.set("Content-Range", `bytes ${offset}-${offset + length - 1}/${obj.size}`);
      headers.set("Content-Length", String(length));
    }

    return new Response(isHead ? null : obj.body, {
      status,
      headers,
    });
  } catch {
    return jsonError(c, 500, "internal_error", "读取安装包失败");
  }
}

export async function handleAdminListReleases(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const platform = parseReleasePlatform(c.req.query("platform"));
  if (!platform) {
    return jsonError(c, 400, "bad_request", "平台须为 macos 或 windows");
  }

  const db = services.getDb();
  try {
    const releases = await listAppReleases(db, platform, 30);
    const latestRelease = releases.find((r) => r.isActive) ?? null;
    return jsonOk(c, { platform, latestRelease, releases }, 200);
  } catch {
    return jsonError(c, 500, "internal_error", "读取版本推送列表失败");
  }
}

async function windowsReleaseReadyError(c: Context<{ Bindings: WorkerEnv }>, version: string): Promise<string | null> {
  const bucket = c.env.RELEASES_BUCKET;
  try {
    if (!bucket) throw new Error("请先配置 Windows 安装包分发存储");
    await getWindowsAssets(bucket, version);
    const packages = await Promise.all(windowsArchitectures.map(arch => bucket.head(windowsPackageName(version, arch))));
    if (packages.some(pkg => !pkg || pkg.size < 1)) throw new Error("请先上传该 Windows 版本的 x64 和 ARM64 更新包");
    return null;
  } catch (err) {
    return err instanceof Error ? err.message : "检查 Windows 分发文件失败";
  }
}

export async function handleAdminPublishRelease(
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

  const platform = parseReleasePlatform(req["platform"]);
  if (!platform) {
    return jsonError(c, 400, "bad_request", "平台须为 macos 或 windows");
  }

  const fields = parseReleaseOverrides(req, platform, { validateDownloadUrl: true });
  if (!fields.ok) {
    return jsonError(c, 400, "bad_request", fields.error);
  }
  const version = fields.value.version;
  if (!version) {
    return jsonError(
      c,
      400,
      "bad_request",
      "版本号格式无效，请使用三段语义化版本（例如 1.0.3）"
    );
  }
  const downloadUrl = fields.value.downloadUrl;
  if (!downloadUrl) {
    return jsonError(
      c,
      400,
      "bad_request",
      "请填写所选平台安装包的 HTTPS 下载地址"
    );
  }
  const sha256 = fields.value.sha256 ?? "";
  const build = fields.value.build ?? 1;
  const releaseNotes = fields.value.releaseNotes ?? "";
  const forceUpdate = getBooleanField(req, "forceUpdate") ?? false;
  const isActive = getBooleanField(req, "isActive") ?? true;

  if (platform === "windows" && isActive) {
    const unavailableErr = await windowsReleaseReadyError(c, version);
    if (unavailableErr) return jsonError(c, 409, "release_unavailable", unavailableErr);
  }

  try {
    const inserted = await insertAppReleaseRecord(services, auth.admin, {
      platform,
      version,
      build,
      downloadUrl,
      sha256,
      releaseNotes,
      forceUpdate,
      isActive,
    });
    await purgeReleaseEdgeCache(c, platform);
    return jsonOk(c, { release: appReleaseToView(inserted) }, 201);
  } catch {
    return jsonError(c, 500, "internal_error", "发布客户端更新失败");
  }
}

export async function handleAdminFetchGithubLatestRelease(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const platform = parseReleasePlatform(c.req.query("platform"));
  if (!platform) return jsonError(c, 400, "bad_request", "平台须为 macos 或 windows");
  const tag = c.req.query("tag");
  const result = await fetchGithubReleaseCandidate(c, services, platform, tag);
  if (!result.ok) {
    return jsonError(c, result.status, result.code, result.error);
  }

  const { asset, ...rest } = result.candidate;
  return jsonOk(
    c,
    {
      github: {
        ...rest,
        asset: {
          id: asset.id,
          name: asset.name,
          size: asset.size,
          contentType: asset.contentType,
          r2Filename: asset.r2Filename,
          r2Mirrored: asset.r2Mirrored,
        },
      },
    },
    200
  );
}

export async function handleAdminPublishGithubRelease(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const parsed = await readJsonObject(c, true);
  if (!parsed.ok) {
    return jsonError(c, 400, "bad_request", parsed.error);
  }
  const req = parsed.data;

  const platform = parseReleasePlatform(req["platform"]);
  if (!platform) {
    return jsonError(c, 400, "bad_request", "平台须为 macos 或 windows");
  }

  const requestedTag = getStringField(req, "tagName");
  const candidateRes = await fetchGithubReleaseCandidate(
    c,
    services,
    platform,
    requestedTag
  );
  if (!candidateRes.ok) {
    return jsonError(
      c,
      candidateRes.status,
      candidateRes.code,
      candidateRes.error
    );
  }
  const candidate = candidateRes.candidate;
  const overrides = parseReleaseOverrides(req, platform);
  if (!overrides.ok) {
    return jsonError(c, 400, "bad_request", overrides.error);
  }
  const version = overrides.value.version ?? candidate.version;
  const build = overrides.value.build ?? candidate.build;
  const sha256 = overrides.value.sha256 || candidate.sha256;
  const releaseNotes = overrides.value.releaseNotes ?? candidate.releaseNotes;
  const forceUpdate = getBooleanField(req, "forceUpdate") ?? false;
  const isActive = getBooleanField(req, "isActive") ?? true;
  const forceMirror = getBooleanField(req, "forceMirror") ?? false;

  const bucket = c.env.RELEASES_BUCKET;
  let finalDownloadUrl = candidate.downloadUrl;
  let r2Mirrored = false;
  let reusedR2Cache = false;
  let r2Key: string | null = null;

  if (platform === "windows") {
    if (version !== candidate.version || !bucket) {
      return jsonError(c, 400, "bad_request", "Windows 更新须使用 GitHub 原版本号并配置 R2 分发存储");
    }
    try {
      await mirrorWindowsChannel(bucket, services.fetchGithub, candidate, candidateRes.assets, c.env.GITHUB_TOKEN);
    } catch (err) {
      return jsonError(c, 502, "release_unavailable", err instanceof Error ? err.message : "同步 Windows 双架构安装包失败");
    }
  }

  if (bucket) {
    let mirrorCandidate = candidate;
    if (version !== candidate.version || sha256 !== candidate.sha256) {
      const nextR2Filename = buildMirroredAssetFilename(
        candidate.asset.name,
        version,
        platform
      );
      let nextR2Mirrored = false;
      if (!forceMirror) {
        try {
          const headObj = await bucket.head(nextR2Filename);
          if (headObj && headObj.size > 0) {
            const metaSha = (headObj.customMetadata?.sha256 ?? "").toLowerCase();
            const sizeMatches =
              !candidate.asset.size || headObj.size === Number(candidate.asset.size);
            const shaMatches = !sha256 || !metaSha || metaSha === sha256;
            nextR2Mirrored = sizeMatches && shaMatches;
          }
        } catch {
          nextR2Mirrored = false;
        }
      }
      mirrorCandidate = {
        ...candidate,
        version,
        sha256,
        asset: {
          ...candidate.asset,
          r2Filename: nextR2Filename,
          r2Mirrored: nextR2Mirrored,
        },
      };
    }

    const mirrorRes = await mirrorGithubAssetToR2(
      bucket,
      services.fetchGithub,
      mirrorCandidate,
      c.env.GITHUB_TOKEN,
      forceMirror
    );
    if (!mirrorRes.ok) {
      return jsonError(c, mirrorRes.status, "bad_gateway", mirrorRes.error);
    }
    r2Mirrored = true;
    reusedR2Cache = mirrorRes.reusedR2Cache;
    r2Key = mirrorRes.r2Key;
    finalDownloadUrl = `${getRequestOrigin(c)}/api/v1/client/release/download/${mirrorRes.r2Key}`;
  } else {
    const validated = validateReleaseDownloadUrl(candidate.browserDownloadUrl, platform);
    if (!validated) {
      return jsonError(c, 502, "bad_gateway", "GitHub 安装包下载地址无效");
    }
    finalDownloadUrl = validated;
  }

  try {
    const inserted = await insertAppReleaseRecord(services, auth.admin, {
      platform,
      version,
      build,
      downloadUrl: finalDownloadUrl,
      sha256,
      releaseNotes,
      forceUpdate,
      isActive,
      auditExtra: {
        source: "github",
        repo: candidate.repo,
        tagName: candidate.tagName,
        r2Mirrored,
        reusedR2Cache,
        r2Key,
      },
    });
    await purgeReleaseEdgeCache(c, platform);
    return jsonOk(
      c,
      {
        release: appReleaseToView(inserted),
        github: {
          repo: candidate.repo,
          tagName: candidate.tagName,
          assetName: candidate.asset.name,
          r2Mirrored,
          reusedR2Cache,
          r2Key,
        },
      },
      201
    );
  } catch {
    return jsonError(c, 500, "internal_error", "发布 GitHub 客户端更新失败");
  }
}

export async function handleAdminUpdateRelease(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const releaseId = (c.req.param("id") ?? "").trim();
  if (!RELEASE_ID_RE.test(releaseId)) {
    return jsonError(c, 400, "bad_request", "无效的发布记录 ID");
  }

  const parsed = await readJsonObject(c, false);
  if (!parsed.ok) {
    return jsonError(c, 400, "bad_request", parsed.error);
  }
  const req = parsed.data;
  const db = services.getDb();

  const txRes = await runTx(
    c,
    db,
    async (tx) => {
      await tx.query("LOCK TABLE app_releases IN SHARE ROW EXCLUSIVE MODE");
      const existingRes = await tx.query<AppReleaseRow>(
        `SELECT ${APP_RELEASE_SELECT_COLS} FROM app_releases WHERE id = $1`,
        [releaseId]
      );
      const existing = existingRes.rows[0];
      if (!existing) {
        throw new TxAbortError(404, "not_found", "发布记录不存在");
      }
      if (
        req["platform"] !== undefined &&
        parseReleasePlatform(req["platform"]) !== existing.platform
      ) {
        throw new TxAbortError(400, "bad_request", "不能更改发布记录所属平台");
      }

      const patch = parseReleaseOverrides(req, existing.platform, {
        strictBooleans: true,
        validateDownloadUrl: true,
      });
      if (!patch.ok) {
        throw new TxAbortError(400, "bad_request", patch.error);
      }
      const nextVersion = patch.value.version ?? existing.version;
      const nextBuild = patch.value.build ?? Math.max(1, Number(existing.build) || 1);
      const nextUrl = patch.value.downloadUrl ?? existing.download_url;
      const nextSha256 = patch.value.sha256 ?? existing.sha256;
      const nextNotes = patch.value.releaseNotes ?? existing.release_notes;
      const nextForce = patch.value.forceUpdate ?? Boolean(existing.force_update);
      const nextActive = patch.value.isActive ?? Boolean(existing.is_active);

      if (existing.platform === "windows" && nextActive && (!existing.is_active || nextVersion !== existing.version)) {
        const unavailableErr = await windowsReleaseReadyError(c, nextVersion);
        if (unavailableErr) {
          throw new TxAbortError(409, "release_unavailable", unavailableErr);
        }
      }

      if (nextActive && !existing.is_active) {
        await tx.query(
          `UPDATE app_releases SET is_active = FALSE, updated_at = NOW() WHERE platform = $1 AND is_active = TRUE AND id <> $2`,
          [existing.platform, releaseId]
        );
      }

      const res = await tx.query<AppReleaseRow>(
        `UPDATE app_releases
         SET version = $1,
             build = $2,
             download_url = $3,
             sha256 = $4,
             release_notes = $5,
             force_update = $6,
             is_active = $7,
             updated_at = NOW()
         WHERE id = $8
         RETURNING ${APP_RELEASE_SELECT_COLS}`,
        [
          nextVersion,
          nextBuild,
          nextUrl,
          nextSha256,
          nextNotes,
          nextForce,
          nextActive,
          releaseId,
        ]
      );
      const row = res.rows[0];
      if (!row) {
        throw new Error("update app_release failed");
      }

      const action =
        existing.is_active && !nextActive
          ? "admin.release_recalled"
          : "admin.release_updated";

      return { row, action };
    },
    "更新版本推送记录失败"
  );
  if (!txRes.ok) {
    return txRes.response;
  }

  const { row, action } = txRes.value;
  await writeAuditLog(db, {
    actorUserId: auth.admin.id,
    actorType: "admin",
    actorName: auth.admin.username,
    action,
    targetType: "release",
    targetId: row.id,
    detail: {
      platform: row.platform,
      version: row.version,
      build: Math.max(1, Number(row.build) || 1),
      isActive: Boolean(row.is_active),
      forceUpdate: Boolean(row.force_update),
    },
  });
  await pgCacheInvalidateNamespaces(db, [CACHE_NS_APP_RELEASE]);
  await purgeReleaseEdgeCache(c, row.platform);
  return jsonOk(c, { release: appReleaseToView(row) }, 200);
}

export async function handleAdminDeleteRelease(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const releaseId = (c.req.param("id") ?? "").trim();
  if (!RELEASE_ID_RE.test(releaseId)) {
    return jsonError(c, 400, "bad_request", "无效的发布记录 ID");
  }

  const rawPlatform = c.req.query("platform");
  const platform = rawPlatform === undefined ? null : parseReleasePlatform(rawPlatform);
  if (rawPlatform !== undefined && !platform) return jsonError(c, 400, "bad_request", "平台须为 macos 或 windows");

  const db = services.getDb();
  try {
    const deleted = await db.withTransaction(async (tx) => {
      const res = await tx.query<AppReleaseRow>(
        `DELETE FROM app_releases WHERE id = $1 AND ($2::text IS NULL OR platform = $2) RETURNING ${APP_RELEASE_SELECT_COLS}`,
        [releaseId, platform]
      );
      const row = res.rows[0];
      if (!row) {
        return null;
      }
      return row;
    });

    if (!deleted) {
      return jsonError(c, 404, "not_found", "发布记录不存在");
    }

    await writeAuditLog(db, {
      actorUserId: auth.admin.id,
      actorType: "admin",
      actorName: auth.admin.username,
      action: "admin.release_deleted",
      targetType: "release",
      targetId: deleted.id,
      detail: { platform: deleted.platform, version: deleted.version, build: Number(deleted.build) || 1 },
    });

    await pgCacheInvalidateNamespaces(db, [CACHE_NS_APP_RELEASE]);
    await purgeReleaseEdgeCache(c, deleted.platform);
    return jsonOk(c, { ok: true, id: deleted.id }, 200);
  } catch {
    return jsonError(c, 500, "internal_error", "删除发布记录失败");
  }
}
