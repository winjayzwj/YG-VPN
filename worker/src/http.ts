import { createHash } from "node:crypto";
import type { Context } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import type { DbQueryable } from "./db.js";
import type { ApiErrorEnvelope, WorkerEnv } from "./types.js";

export const MAX_JSON_BODY_BYTES = 1024 * 1024; // 1 MiB
export const MAX_SUBSCRIPTION_JSON_BODY_BYTES = 6 * 1024 * 1024; // 6 MiB (for 4 MiB YAML + JSON overhead)

export function jsonOk(
  c: Context<{ Bindings: WorkerEnv }>,
  payload: unknown,
  status: ContentfulStatusCode = 200
): Response {
  c.header("Cache-Control", "no-store");
  return c.json(payload, status);
}

export function etagMatches(ifNoneMatch: string | null | undefined, etag: string): boolean {
  if (!ifNoneMatch || !etag) {
    return false;
  }
  const bare = etag.replace(/^W\//, "");
  return ifNoneMatch
    .split(",")
    .some((t) => t.trim() === "*" || t.trim().replace(/^W\//, "") === bare);
}

/**
 * jsonOk plus a weak ETag over `etagBasis` (defaults to payload); answers 304 on If-None-Match hit.
 */
export function jsonOkWithEtag(
  c: Context<{ Bindings: WorkerEnv }>,
  payload: unknown,
  etagBasis: unknown = payload
): Response {
  const etag = `W/"${createHash("sha1").update(JSON.stringify(etagBasis)).digest("base64url")}"`;
  c.header("ETag", etag);
  if (etagMatches(c.req.header("If-None-Match"), etag)) {
    c.header("Cache-Control", "no-store");
    return c.body(null, 304);
  }
  return jsonOk(c, payload, 200);
}

export function jsonError(
  c: Context<{ Bindings: WorkerEnv }>,
  status: ContentfulStatusCode,
  code: string,
  message: string,
  remainingAttempts?: number
): Response {
  const body: ApiErrorEnvelope = {
    error:
      remainingAttempts === undefined
        ? { code, message }
        : { code, message, remainingAttempts },
  };
  c.header("Cache-Control", "no-store");
  return c.json(body, status);
}

export class TxAbortError extends Error {
  constructor(
    readonly status: ContentfulStatusCode,
    readonly code: string,
    readonly errorMessage: string
  ) {
    super(errorMessage);
    this.name = "TxAbortError";
  }
}

export async function runTx<T>(
  c: Context<{ Bindings: WorkerEnv }>,
  db: { withTransaction<R>(fn: (tx: DbQueryable) => Promise<R>): Promise<R> },
  fn: (tx: DbQueryable) => Promise<T>,
  fallbackMessage: string
): Promise<{ ok: true; value: T } | { ok: false; response: Response }> {
  try {
    return { ok: true, value: await db.withTransaction(fn) };
  } catch (err) {
    if (err instanceof TxAbortError) {
      return {
        ok: false,
        response: jsonError(c, err.status, err.code, err.errorMessage),
      };
    }
    return {
      ok: false,
      response: jsonError(c, 500, "internal_error", fallbackMessage),
    };
  }
}

export type ReadLimitedTextResult =
  | { ok: true; text: string; byteLength: number }
  | { ok: false; kind: "too_large" | "io_error"; error: string };

/**
 * Reads a UTF-8 text body from a ReadableStream with a hard byte limit.
 * Always cancels the stream on overflow or I/O error so Workers/sockets release connections promptly.
 */
export async function readBodyTextLimited(
  body: ReadableStream<Uint8Array> | null,
  contentLengthHeader: string | null | undefined,
  maxBytes: number,
  messages: { tooLarge: string; ioError: string }
): Promise<ReadLimitedTextResult> {
  if (contentLengthHeader) {
    const n = Number(contentLengthHeader);
    if (Number.isFinite(n) && n > maxBytes) {
      await body?.cancel().catch(() => {});
      return { ok: false, kind: "too_large", error: messages.tooLarge };
    }
  }

  if (!body) {
    return { ok: true, text: "", byteLength: 0 };
  }

  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value) {
        continue;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false, kind: "too_large", error: messages.tooLarge };
      }
      chunks.push(value);
    }
  } catch {
    await reader.cancel().catch(() => {});
    return { ok: false, kind: "io_error", error: messages.ioError };
  } finally {
    reader.releaseLock();
  }

  if (total === 0) {
    return { ok: true, text: "", byteLength: 0 };
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return {
    ok: true,
    text: new TextDecoder("utf-8").decode(merged),
    byteLength: total,
  };
}

/**
 * Reads a fetch Response body as UTF-8 text with a hard byte limit,
 * cancelling the underlying stream on early abort/overflow.
 */
export async function readResponseTextLimited(
  res: Response,
  maxBytes: number,
  messages: { tooLarge: string; ioError: string }
): Promise<ReadLimitedTextResult> {
  const cl = res.headers.get("content-length");
  if (cl) {
    const n = Number(cl);
    if (Number.isFinite(n) && n > maxBytes) {
      await res.body?.cancel().catch(() => {});
      return { ok: false, kind: "too_large", error: messages.tooLarge };
    }
  }

  if (res.body) {
    return readBodyTextLimited(res.body, null, maxBytes, messages);
  }

  try {
    const text = await res.text();
    const byteLength = new TextEncoder().encode(text).byteLength;
    if (byteLength > maxBytes) {
      return { ok: false, kind: "too_large", error: messages.tooLarge };
    }
    return { ok: true, text, byteLength };
  } catch {
    return { ok: false, kind: "io_error", error: messages.ioError };
  }
}

export type JsonParseResult =
  | { ok: true; data: Record<string, unknown> }
  | { ok: false; error: string };

/**
 * Reads and parses a JSON object request body with a strict byte limit,
 * preventing unbounded memory buffering on Workers.
 */
export async function readJsonObject(
  c: Context<{ Bindings: WorkerEnv }>,
  allowEmpty = false,
  maxBytes = MAX_JSON_BODY_BYTES
): Promise<JsonParseResult> {
  const limitLabel =
    maxBytes >= 1024 * 1024
      ? `${Math.round((maxBytes / (1024 * 1024)) * 10) / 10} MiB`
      : `${maxBytes} B`;

  const bodyRes = await readBodyTextLimited(
    c.req.raw.body,
    c.req.header("content-length"),
    maxBytes,
    {
      tooLarge: `请求体过大（上限 ${limitLabel}）`,
      ioError: "读取请求体失败",
    }
  );
  if (!bodyRes.ok) {
    return { ok: false, error: bodyRes.error };
  }

  const text = bodyRes.text.trim();
  if (bodyRes.byteLength === 0 || text === "") {
    if (allowEmpty) {
      return { ok: true, data: {} };
    }
    return { ok: false, error: "请求体不是有效的 JSON 格式" };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false, error: "请求体不是有效的 JSON 格式" };
  }

  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { ok: false, error: "请求体必须为 JSON 对象" };
  }

  return { ok: true, data: parsed as Record<string, unknown> };
}

function tryWaitUntil(
  c: Context<{ Bindings: WorkerEnv }>,
  task: Promise<unknown>
): Promise<void> | null {
  const safeTask: Promise<void> = task.then(
    () => undefined,
    (err: unknown) => {
      console.error(
        JSON.stringify({
          message: "background_task_error",
          error: err instanceof Error ? err.message : String(err),
        })
      );
    }
  );
  try {
    const execCtx = c.executionCtx;
    if (execCtx && typeof execCtx.waitUntil === "function") {
      execCtx.waitUntil(safeTask);
      return null;
    }
  } catch {
    // No ExecutionContext in unit test environments.
  }
  return safeTask;
}

export function scheduleBackground(
  c: Context<{ Bindings: WorkerEnv }>,
  task: Promise<unknown>
): void {
  void tryWaitUntil(c, task);
}

export async function runDeferred(
  c: Context<{ Bindings: WorkerEnv }>,
  task: Promise<unknown>
): Promise<void> {
  const pending = tryWaitUntil(c, task);
  if (pending) {
    await pending;
  }
}

export function getStringField(
  obj: Record<string, unknown>,
  key: string
): string | undefined {
  const v = obj[key];
  return typeof v === "string" ? v : undefined;
}

export function getBooleanField(
  obj: Record<string, unknown>,
  key: string
): boolean | undefined {
  const v = obj[key];
  return typeof v === "boolean" ? v : undefined;
}

export function getIntField(
  obj: Record<string, unknown>,
  key: string
): number | undefined {
  const v = obj[key];
  if (typeof v === "number" && Number.isInteger(v)) {
    return v;
  }
  return undefined;
}

export function getStringArrayField(
  obj: Record<string, unknown>,
  key: string
): string[] | undefined {
  const v = obj[key];
  if (!Array.isArray(v)) {
    return undefined;
  }
  const out: string[] = [];
  for (const item of v) {
    if (typeof item === "string") {
      out.push(item);
    }
  }
  return out;
}
