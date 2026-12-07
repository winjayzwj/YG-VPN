import type { Context } from "hono";
import { randomHex } from "../crypto.js";
import {
  APP_RELEASE_SELECT_COLS,
  CACHE_NS_APP_RELEASE,
  appReleaseToView,
  getActiveAppRelease,
  listAppReleases,
  pgCacheInvalidateNamespaces,
  writeAuditLog,
} from "../db.js";
import {
  getBooleanField,
  getIntField,
  getStringField,
  jsonError,
  jsonOk,
  readJsonObject,
} from "../http.js";
import type {
  AppReleasePlatform,
  AppReleaseRow,
  WorkerEnv,
} from "../types.js";
import { authenticateAdmin, type RuntimeServices } from "./auth-client.js";

const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const RELEASE_ID_RE = /^[a-z0-9][a-z0-9_-]{3,63}$/;
const RELEASE_ASSET_FILENAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(?:dmg|zip)$/;
const MAX_RELEASE_NOTES_LEN = 4000;

function normalizePlatform(raw: string | undefined): AppReleasePlatform | null {
  const trimmed = (raw ?? "").trim().toLowerCase();
  if (!trimmed || trimmed === "macos") {
    return "macos";
  }
  return null;
}

export function normalizeReleaseVersion(raw: string): string | null {
  const cleaned = raw.trim().replace(/^[vV]/, "");
  if (!cleaned || cleaned.length > 32 || !SEMVER_RE.test(cleaned)) {
    return null;
  }
  return cleaned;
}

export function validateReleaseDownloadUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 1024) {
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:") {
      return null;
    }
    if (!parsed.hostname) {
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

export async function handleClientGetRelease(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const platform = normalizePlatform(c.req.query("platform"));
  if (!platform) {
    return jsonError(c, 400, "bad_request", "暂仅支持 macos 平台版本查询");
  }

  const db = services.getDb();
  try {
    const { release, cacheHit } = await getActiveAppRelease(db, platform);
    c.header("X-YG-Cache", cacheHit ? "HIT" : "MISS");
    return jsonOk(c, { platform, latestRelease: release }, 200);
  } catch {
    return jsonError(c, 500, "internal_error", "查询客户端最新版本失败");
  }
}

export async function handleClientDownloadReleaseAsset(
  c: Context<{ Bindings: WorkerEnv }>,
  _services: RuntimeServices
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
    const obj = isHead ? await bucket.head(filename) : await bucket.get(filename);
    if (!obj || (!isHead && !obj.body)) {
      return jsonError(c, 404, "not_found", "安装包文件不存在");
    }

    const defaultContentType = filename.toLowerCase().endsWith(".dmg")
      ? "application/x-apple-diskimage"
      : "application/zip";
    const headers = new Headers();
    headers.set("Content-Type", obj.httpMetadata?.contentType || defaultContentType);
    headers.set("Content-Length", String(obj.size));
    if (obj.httpEtag || obj.etag) {
      headers.set("ETag", obj.httpEtag || obj.etag || "");
    }
    headers.set("Content-Disposition", `attachment; filename="${filename}"`);
    headers.set("Cache-Control", "public, max-age=31536000, immutable");
    headers.set("X-Content-Type-Options", "nosniff");

    return new Response(isHead ? null : obj.body, {
      status: 200,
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

  const platform = normalizePlatform(c.req.query("platform"));
  if (!platform) {
    return jsonError(c, 400, "bad_request", "暂仅支持 macos 平台");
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

  const platform = normalizePlatform(getStringField(req, "platform") ?? "macos");
  if (!platform) {
    return jsonError(c, 400, "bad_request", "暂仅支持 macos 平台");
  }

  const version = normalizeReleaseVersion(getStringField(req, "version") ?? "");
  if (!version) {
    return jsonError(
      c,
      400,
      "bad_request",
      "版本号格式无效，请使用三段语义化版本（例如 1.0.3）"
    );
  }

  const downloadUrl = validateReleaseDownloadUrl(
    getStringField(req, "downloadUrl") ?? ""
  );
  if (!downloadUrl) {
    return jsonError(
      c,
      400,
      "bad_request",
      "下载地址无效，必须为可访问的 https:// 链接"
    );
  }

  const sha256 = normalizeReleaseSha256(getStringField(req, "sha256") ?? "");
  if (sha256 === null) {
    return jsonError(
      c,
      400,
      "bad_request",
      "SHA-256 校验值格式无效，应为 64 位十六进制字符串或留空"
    );
  }

  const buildRaw = getIntField(req, "build");
  const build = buildRaw === undefined ? 1 : buildRaw;
  if (build < 1 || build > 999_999) {
    return jsonError(c, 400, "bad_request", "Build 号须为 1 ~ 999999 的整数");
  }

  const releaseNotes = (getStringField(req, "releaseNotes") ?? "").trim();
  if (releaseNotes.length > MAX_RELEASE_NOTES_LEN) {
    return jsonError(
      c,
      400,
      "bad_request",
      `更新说明不能超过 ${MAX_RELEASE_NOTES_LEN} 个字符`
    );
  }

  const forceUpdate = getBooleanField(req, "forceUpdate") ?? false;
  const isActive = getBooleanField(req, "isActive") ?? true;
  const id = `rel_${randomHex(8)}`;
  const db = services.getDb();

  try {
    const inserted = await db.withTransaction(async (tx) => {
      if (isActive) {
        await tx.query(
          `UPDATE app_releases SET is_active = FALSE, updated_at = NOW() WHERE platform = $1 AND is_active = TRUE`,
          [platform]
        );
      }

      const res = await tx.query<AppReleaseRow>(
        `INSERT INTO app_releases (id, platform, version, build, download_url, sha256, release_notes, force_update, is_active, published_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING ${APP_RELEASE_SELECT_COLS}`,
        [
          id,
          platform,
          version,
          build,
          downloadUrl,
          sha256,
          releaseNotes,
          forceUpdate,
          isActive,
          auth.admin.username,
        ]
      );
      const row = res.rows[0];
      if (!row) {
        throw new Error("insert app_release failed");
      }

      await writeAuditLog(tx, {
        actorUserId: auth.admin.id,
        actorType: "admin",
        actorName: auth.admin.username,
        action: "admin.release_published",
        targetType: "release",
        targetId: row.id,
        detail: {
          platform,
          version,
          build,
          forceUpdate,
          isActive,
          hasSha256: sha256.length === 64,
        },
      });

      return row;
    });

    await pgCacheInvalidateNamespaces(db, [CACHE_NS_APP_RELEASE]);
    return jsonOk(c, { release: appReleaseToView(inserted) }, 201);
  } catch {
    return jsonError(c, 500, "internal_error", "发布客户端更新失败");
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

  try {
    const existingRes = await db.query<AppReleaseRow>(
      `SELECT ${APP_RELEASE_SELECT_COLS} FROM app_releases WHERE id = $1`,
      [releaseId]
    );
    const existing = existingRes.rows[0];
    if (!existing) {
      return jsonError(c, 404, "not_found", "发布记录不存在");
    }

    let nextVersion = existing.version;
    if (req["version"] !== undefined) {
      const normalized = normalizeReleaseVersion(
        getStringField(req, "version") ?? ""
      );
      if (!normalized) {
        return jsonError(
          c,
          400,
          "bad_request",
          "版本号格式无效，请使用三段语义化版本（例如 1.0.3）"
        );
      }
      nextVersion = normalized;
    }

    let nextBuild = Math.max(1, Number(existing.build) || 1);
    if (req["build"] !== undefined) {
      const b = getIntField(req, "build");
      if (b === undefined || b < 1 || b > 999_999) {
        return jsonError(c, 400, "bad_request", "Build 号须为 1 ~ 999999 的整数");
      }
      nextBuild = b;
    }

    let nextUrl = existing.download_url;
    if (req["downloadUrl"] !== undefined) {
      const validated = validateReleaseDownloadUrl(
        getStringField(req, "downloadUrl") ?? ""
      );
      if (!validated) {
        return jsonError(
          c,
          400,
          "bad_request",
          "下载地址无效，必须为可访问的 https:// 链接"
        );
      }
      nextUrl = validated;
    }

    let nextSha256 = existing.sha256;
    if (req["sha256"] !== undefined) {
      const normalized = normalizeReleaseSha256(
        getStringField(req, "sha256") ?? ""
      );
      if (normalized === null) {
        return jsonError(
          c,
          400,
          "bad_request",
          "SHA-256 校验值格式无效，应为 64 位十六进制字符串或留空"
        );
      }
      nextSha256 = normalized;
    }

    let nextNotes = existing.release_notes;
    if (req["releaseNotes"] !== undefined) {
      const notes = (getStringField(req, "releaseNotes") ?? "").trim();
      if (notes.length > MAX_RELEASE_NOTES_LEN) {
        return jsonError(
          c,
          400,
          "bad_request",
          `更新说明不能超过 ${MAX_RELEASE_NOTES_LEN} 个字符`
        );
      }
      nextNotes = notes;
    }

    let nextForce = Boolean(existing.force_update);
    if (req["forceUpdate"] !== undefined) {
      const f = getBooleanField(req, "forceUpdate");
      if (f === undefined) {
        return jsonError(c, 400, "bad_request", "forceUpdate 必须为布尔值");
      }
      nextForce = f;
    }

    let nextActive = Boolean(existing.is_active);
    if (req["isActive"] !== undefined) {
      const a = getBooleanField(req, "isActive");
      if (a === undefined) {
        return jsonError(c, 400, "bad_request", "isActive 必须为布尔值");
      }
      nextActive = a;
    }

    const updated = await db.withTransaction(async (tx) => {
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
      await writeAuditLog(tx, {
        actorUserId: auth.admin.id,
        actorType: "admin",
        actorName: auth.admin.username,
        action,
        targetType: "release",
        targetId: row.id,
        detail: {
          version: nextVersion,
          build: nextBuild,
          isActive: nextActive,
          forceUpdate: nextForce,
        },
      });

      return row;
    });

    await pgCacheInvalidateNamespaces(db, [CACHE_NS_APP_RELEASE]);
    return jsonOk(c, { release: appReleaseToView(updated) }, 200);
  } catch {
    return jsonError(c, 500, "internal_error", "更新版本推送记录失败");
  }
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

  const db = services.getDb();
  try {
    const deleted = await db.withTransaction(async (tx) => {
      const res = await tx.query<AppReleaseRow>(
        `DELETE FROM app_releases WHERE id = $1 RETURNING ${APP_RELEASE_SELECT_COLS}`,
        [releaseId]
      );
      const row = res.rows[0];
      if (!row) {
        return null;
      }

      await writeAuditLog(tx, {
        actorUserId: auth.admin.id,
        actorType: "admin",
        actorName: auth.admin.username,
        action: "admin.release_deleted",
        targetType: "release",
        targetId: row.id,
        detail: { version: row.version, build: Number(row.build) || 1 },
      });
      return row;
    });

    if (!deleted) {
      return jsonError(c, 404, "not_found", "发布记录不存在");
    }

    await pgCacheInvalidateNamespaces(db, [CACHE_NS_APP_RELEASE]);
    return jsonOk(c, { ok: true, id: deleted.id }, 200);
  } catch {
    return jsonError(c, 500, "internal_error", "删除发布记录失败");
  }
}
