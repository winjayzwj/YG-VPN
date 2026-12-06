import type { Context } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import type { ApiErrorEnvelope, WorkerEnv } from "./types.js";

export const MAX_JSON_BODY_BYTES = 1024 * 1024; // 1 MiB

export function jsonOk(
  c: Context<{ Bindings: WorkerEnv }>,
  payload: unknown,
  status: ContentfulStatusCode = 200
): Response {
  c.header("Cache-Control", "no-store");
  return c.json(payload, status);
}

export function jsonError(
  c: Context<{ Bindings: WorkerEnv }>,
  status: ContentfulStatusCode,
  code: string,
  message: string
): Response {
  const body: ApiErrorEnvelope = {
    error: { code, message },
  };
  c.header("Cache-Control", "no-store");
  return c.json(body, status);
}

export function jsonErrorWithRemaining(
  c: Context<{ Bindings: WorkerEnv }>,
  status: ContentfulStatusCode,
  code: string,
  message: string,
  remainingAttempts: number
): Response {
  const body: ApiErrorEnvelope = {
    error: { code, message, remainingAttempts },
  };
  c.header("Cache-Control", "no-store");
  return c.json(body, status);
}

export type JsonParseResult =
  | { ok: true; data: Record<string, unknown> }
  | { ok: false; error: string };

/**
 * Reads and parses a JSON object request body with a strict 1 MiB limit,
 * preventing unbounded memory buffering on Workers.
 */
export async function readJsonObject(
  c: Context<{ Bindings: WorkerEnv }>,
  allowEmpty = false
): Promise<JsonParseResult> {
  const contentLength = c.req.header("content-length");
  if (contentLength) {
    const n = Number(contentLength);
    if (Number.isFinite(n) && n > MAX_JSON_BODY_BYTES) {
      return { ok: false, error: "请求体过大（上限 1 MiB）" };
    }
  }

  const bodyStream = c.req.raw.body;
  if (!bodyStream) {
    if (allowEmpty) {
      return { ok: true, data: {} };
    }
    return { ok: false, error: "请求体不是有效的 JSON 格式" };
  }

  const reader = bodyStream.getReader();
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
      if (total > MAX_JSON_BODY_BYTES) {
        await reader.cancel().catch(() => {});
        return { ok: false, error: "请求体过大（上限 1 MiB）" };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, error: "读取请求体失败" };
  }

  if (total === 0) {
    if (allowEmpty) {
      return { ok: true, data: {} };
    }
    return { ok: false, error: "请求体不是有效的 JSON 格式" };
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  const text = new TextDecoder("utf-8").decode(merged).trim();
  if (text === "") {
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

export function scheduleBackground(
  c: Context<{ Bindings: WorkerEnv }>,
  task: Promise<unknown>
): void {
  const safeTask = task.catch((err: unknown) => {
    console.error(
      JSON.stringify({
        message: "background_task_error",
        error: err instanceof Error ? err.message : String(err),
      })
    );
  });
  try {
    const execCtx = c.executionCtx;
    if (execCtx && typeof execCtx.waitUntil === "function") {
      execCtx.waitUntil(safeTask);
      return;
    }
  } catch {
    // No ExecutionContext in unit test environments; promise is already caught.
  }
}

export async function runDeferred(
  c: Context<{ Bindings: WorkerEnv }>,
  task: Promise<unknown>
): Promise<void> {
  const safeTask = task.catch((err: unknown) => {
    console.error(
      JSON.stringify({
        message: "background_task_error",
        error: err instanceof Error ? err.message : String(err),
      })
    );
  });
  try {
    const execCtx = c.executionCtx;
    if (execCtx && typeof execCtx.waitUntil === "function") {
      execCtx.waitUntil(safeTask);
      return;
    }
  } catch {
    // Fall through to await in test environments without ExecutionContext.
  }
  await safeTask;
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
