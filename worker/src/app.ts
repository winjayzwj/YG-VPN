import { Hono, type Context } from "hono";
import { TokenManager } from "./crypto.js";
import { NeonDatabase, ensureExtendedSchema, type DbPool } from "./db.js";
import {
  handleAdminAudit,
  handleAdminBootstrap,
  handleAdminBootstrapInit,
  handleAdminCacheStats,
  handleAdminCreateAccount,
  handleAdminCreateAdmin,
  handleAdminCreateNode,
  handleAdminDeleteAccount,
  handleAdminDeleteAdmin,
  handleAdminDeleteNode,
  handleAdminGetNode,
  handleAdminGetSettings,
  handleAdminGrantAccountNode,
  handleAdminListAdmins,
  handleAdminListNodes,
  handleAdminListSessions,
  handleAdminProbeNode,
  handleAdminPurgeCache,
  handleAdminRevokeAccountDevice,
  handleAdminRevokeAccountNode,
  handleAdminRevokeSession,
  handleAdminUpdateAccount,
  handleAdminUpdateAdmin,
  handleAdminUpdateNode,
  handleAdminUpdateSettings,
} from "./handlers/admin.js";
import {
  handleAdminCreateNodeEnrollToken,
  handleAdminGetNodeDeployScript,
  handleAdminGetNodeDeployTemplate,
  handleNodeRegisterByToken,
} from "./handlers/node-deploy.js";
import {
  handleAdminCreateSubscription,
  handleAdminDeleteSubscription,
  handleAdminGetSubscription,
  handleAdminGrantAccountSubscription,
  handleAdminListSubscriptionNodes,
  handleAdminListSubscriptions,
  handleAdminProbeSubscriptionNodes,
  handleAdminRefreshSubscription,
  handleAdminRevokeAccountSubscription,
  handleAdminUpdateSubscription,
} from "./handlers/subscriptions.js";
import {
  handleClientChangePassword,
  handleClientReportTraffic,
  handleClientRevokeDevice,
  handleClientSync,
  handleClientUpdateProfile,
  handleHealth,
  handleLogin,
  handleLogout,
  handleRefresh,
  type RuntimeServices,
} from "./handlers/auth-client.js";
import {
  handleAdminDeleteRelease,
  handleAdminFetchGithubLatestRelease,
  handleAdminListReleases,
  handleAdminPublishGithubRelease,
  handleAdminPublishRelease,
  handleAdminUpdateRelease,
  handleClientDownloadReleaseAsset,
  handleClientGetRelease,
  handleClientListReleases,
} from "./handlers/releases.js";
import { jsonError, scheduleBackground } from "./http.js";
import { createNodeAgentClient, type NodeAgentClient } from "./node-agent.js";
import { defaultTcpProbe, type TcpProbeFn } from "./node-probe.js";
import type { WorkerEnv } from "./types.js";

export interface AppOptions {
  createDb?: (env: WorkerEnv) => DbPool;
  closeDbPerRequest?: boolean;
  createAgent?: (env: WorkerEnv) => NodeAgentClient;
  subscriptionFetch?: typeof fetch;
  githubFetch?: typeof fetch;
  probeTcp?: TcpProbeFn;
  now?: () => Date;
  enableRequestLogs?: boolean;
}

const WEB_UNAVAILABLE_HTML = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>YG VPN 控制面</title></head><body style="font-family:-apple-system,BlinkMacSystemFont,sans-serif;padding:40px;max-width:560px;margin:auto;color:#1f2937"><h2>管理后台静态文件未就绪</h2><p>控制面 API 已运行，但未检测到 Workers Static Assets 绑定（<code>./web/index.html</code>）。请确认已放置管理后台构建产物后刷新重试。</p></body></html>`;

function resolveTokenSecret(env: WorkerEnv): string {
  const primary = (env.YG_TOKEN_SECRET ?? "").trim();
  if (primary) {
    return primary;
  }
  return (env.JWT_SECRET ?? "").trim();
}

export function createApp(options: AppOptions = {}): Hono<{ Bindings: WorkerEnv }> {
  const app = new Hono<{ Bindings: WorkerEnv }>();
  const nowFn = options.now ?? (() => new Date());
  const closeDbPerRequest = options.closeDbPerRequest ?? true;
  const enableRequestLogs = options.enableRequestLogs ?? true;

  const createRequestServices = (
    c: Context<{ Bindings: WorkerEnv }>
  ): { services: RuntimeServices; cleanup: () => void } => {
    let dbInstance: DbPool | null = null;
    let tokenInstance: TokenManager | null = null;
    let agentInstance: NodeAgentClient | null = null;

    const services: RuntimeServices = {
      getDb(): DbPool {
        if (!dbInstance) {
          if (options.createDb) {
            dbInstance = options.createDb(c.env);
          } else {
            const url = (c.env.DATABASE_URL ?? "").trim();
            if (!url) {
              throw new Error("DATABASE_URL is required");
            }
            dbInstance = new NeonDatabase(url);
          }
        }
        return dbInstance;
      },
      getTokens(): TokenManager {
        if (!tokenInstance) {
          tokenInstance = new TokenManager(resolveTokenSecret(c.env), nowFn);
        }
        return tokenInstance;
      },
      getAgent(): NodeAgentClient {
        if (!agentInstance) {
          agentInstance = options.createAgent
            ? options.createAgent(c.env)
            : createNodeAgentClient(c.env, { nowFn });
        }
        return agentInstance;
      },
      fetchSubscription:
        options.subscriptionFetch ?? ((input, init) => fetch(input, init)),
      fetchGithub:
        options.githubFetch ?? ((input, init) => fetch(input, init)),
      probeTcp: options.probeTcp ?? defaultTcpProbe,
      now: nowFn,
    };

    const cleanup = (): void => {
      if (dbInstance && closeDbPerRequest) {
        const toClose = dbInstance;
        dbInstance = null;
        scheduleBackground(c, toClose.close());
      }
    };

    return { services, cleanup };
  };

  // Security headers, optional CORS, and structured request logging.
  app.use("*", async (c, next) => {
    const start = Date.now();
    c.header("X-Content-Type-Options", "nosniff");
    c.header("X-Frame-Options", "DENY");
    c.header("Referrer-Policy", "no-referrer");

    const corsOrigin = (c.env.YG_CORS_ORIGIN ?? c.env.CORS_ORIGIN ?? "").trim();
    if (corsOrigin) {
      const origin = c.req.header("Origin") ?? "";
      const allowOrigin =
        corsOrigin === "*" ? "*" : origin && origin === corsOrigin ? origin : "";
      if (allowOrigin) {
        c.header("Access-Control-Allow-Origin", allowOrigin);
        c.header("Vary", "Origin");
        c.header(
          "Access-Control-Allow-Headers",
          "Authorization, Content-Type, X-Bootstrap-Token"
        );
        c.header(
          "Access-Control-Allow-Methods",
          "GET, POST, PUT, PATCH, DELETE, OPTIONS"
        );
      }
      if (c.req.method === "OPTIONS" && c.req.path.startsWith("/api/")) {
        return c.body(null, 204);
      }
    }

    await next();

    if (enableRequestLogs) {
      console.log(
        JSON.stringify({
          message: "http_request",
          method: c.req.method,
          path: c.req.path,
          status: c.res.status,
          durationMs: Date.now() - start,
        })
      );
    }
    return undefined;
  });

  const withServices =
    (
      handler: (
        c: Context<{ Bindings: WorkerEnv }>,
        services: RuntimeServices
      ) => Promise<Response>,
      opts?: { skipSchemaInit?: boolean }
    ) =>
    async (c: Context<{ Bindings: WorkerEnv }>): Promise<Response> => {
      const { services, cleanup } = createRequestServices(c);
      try {
        if (!opts?.skipSchemaInit) {
          await ensureExtendedSchema(services.getDb());
        }
        return await handler(c, services);
      } finally {
        cleanup();
      }
    };

  const routeMethods = new Map<string, { pattern: RegExp; methods: Set<string> }>();
  const register = (
    methods: string | readonly string[],
    path: string,
    handler: (
      c: Context<{ Bindings: WorkerEnv }>,
      services: RuntimeServices
    ) => Promise<Response>,
    opts?: { skipSchemaInit?: boolean }
  ): void => {
    const list = typeof methods === "string" ? [methods] : [...methods];
    let entry = routeMethods.get(path);
    if (!entry) {
      const regexSrc =
        "^" +
        path
          .replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
          .replace(/:[^/]+/g, "[^/]+") +
        "$";
      entry = { pattern: new RegExp(regexSrc), methods: new Set<string>() };
      routeMethods.set(path, entry);
    }
    for (const m of list) {
      entry.methods.add(m);
    }
    app.on(list, path, withServices(handler, opts));
  };

  // Client & auth routes
  register("GET", "/api/v1/health", handleHealth, { skipSchemaInit: true });
  register("POST", "/api/v1/auth/login", handleLogin);
  register("POST", "/api/v1/auth/refresh", handleRefresh);
  register("POST", "/api/v1/auth/logout", handleLogout);
  register("GET", "/api/v1/client/sync", handleClientSync);
  register("GET", "/api/v1/client/release", handleClientGetRelease);
  register("GET", "/api/v1/client/releases", handleClientListReleases);
  register(
    ["GET", "HEAD"],
    "/api/v1/client/release/download/:filename",
    handleClientDownloadReleaseAsset,
    { skipSchemaInit: true }
  );
  register("PATCH", "/api/v1/client/profile", handleClientUpdateProfile);
  register("POST", "/api/v1/client/password", handleClientChangePassword);
  register("POST", "/api/v1/client/traffic", handleClientReportTraffic);
  register("DELETE", "/api/v1/client/devices/:id", handleClientRevokeDevice);

  // Admin routes
  register("POST", "/api/v1/admin/bootstrap-init", handleAdminBootstrapInit);
  register("GET", "/api/v1/admin/bootstrap", handleAdminBootstrap);
  register("GET", "/api/v1/admin/admins", handleAdminListAdmins);
  register("POST", "/api/v1/admin/admins", handleAdminCreateAdmin);
  register("PATCH", "/api/v1/admin/admins/:id", handleAdminUpdateAdmin);
  register("DELETE", "/api/v1/admin/admins/:id", handleAdminDeleteAdmin);
  register("POST", "/api/v1/admin/accounts", handleAdminCreateAccount);
  register("PATCH", "/api/v1/admin/accounts/:id", handleAdminUpdateAccount);
  register("DELETE", "/api/v1/admin/accounts/:id", handleAdminDeleteAccount);
  register("PUT", "/api/v1/admin/accounts/:id/nodes/:nodeId", handleAdminGrantAccountNode);
  register("DELETE", "/api/v1/admin/accounts/:id/nodes/:nodeId", handleAdminRevokeAccountNode);
  register(
    "PUT",
    "/api/v1/admin/accounts/:id/subscriptions/:subId",
    handleAdminGrantAccountSubscription
  );
  register(
    "DELETE",
    "/api/v1/admin/accounts/:id/subscriptions/:subId",
    handleAdminRevokeAccountSubscription
  );
  register("GET", "/api/v1/admin/subscriptions", handleAdminListSubscriptions);
  register("POST", "/api/v1/admin/subscriptions", handleAdminCreateSubscription);
  register("GET", "/api/v1/admin/subscriptions/:id", handleAdminGetSubscription);
  register("PATCH", "/api/v1/admin/subscriptions/:id", handleAdminUpdateSubscription);
  register("POST", "/api/v1/admin/subscriptions/:id/refresh", handleAdminRefreshSubscription);
  register("GET", "/api/v1/admin/subscriptions/:id/nodes", handleAdminListSubscriptionNodes);
  register("POST", "/api/v1/admin/subscriptions/:id/probe", handleAdminProbeSubscriptionNodes);
  register("DELETE", "/api/v1/admin/subscriptions/:id", handleAdminDeleteSubscription);
  register(
    "DELETE",
    "/api/v1/admin/accounts/:id/devices/:deviceId",
    handleAdminRevokeAccountDevice
  );
  register("POST", "/api/v1/nodes/register", handleNodeRegisterByToken);
  register("GET", "/api/v1/admin/nodes", handleAdminListNodes);
  register("POST", "/api/v1/admin/nodes", handleAdminCreateNode);
  register("GET", "/api/v1/admin/nodes/deploy-template", handleAdminGetNodeDeployTemplate);
  register("POST", "/api/v1/admin/nodes/enroll-token", handleAdminCreateNodeEnrollToken);
  register("GET", "/api/v1/admin/nodes/:id", handleAdminGetNode);
  register("GET", "/api/v1/admin/nodes/:id/deploy-script", handleAdminGetNodeDeployScript);
  register("POST", "/api/v1/admin/nodes/:id/probe", handleAdminProbeNode);
  register("PATCH", "/api/v1/admin/nodes/:id", handleAdminUpdateNode);
  register("DELETE", "/api/v1/admin/nodes/:id", handleAdminDeleteNode);
  register("GET", "/api/v1/admin/audit", handleAdminAudit);
  register("GET", "/api/v1/admin/sessions", handleAdminListSessions);
  register("DELETE", "/api/v1/admin/sessions/:id", handleAdminRevokeSession);
  register("GET", "/api/v1/admin/cache/stats", handleAdminCacheStats);
  register("DELETE", "/api/v1/admin/cache", handleAdminPurgeCache);
  register("GET", "/api/v1/admin/settings", handleAdminGetSettings);
  register("PATCH", "/api/v1/admin/settings", handleAdminUpdateSettings);
  register("GET", "/api/v1/admin/releases", handleAdminListReleases);
  register("GET", "/api/v1/admin/releases/github-latest", handleAdminFetchGithubLatestRelease);
  register("POST", "/api/v1/admin/releases/github-publish", handleAdminPublishGithubRelease);
  register("POST", "/api/v1/admin/releases", handleAdminPublishRelease);
  register("PATCH", "/api/v1/admin/releases/:id", handleAdminUpdateRelease);
  register("DELETE", "/api/v1/admin/releases/:id", handleAdminDeleteRelease);

  // Method-not-allowed & 404 JSON guards for /api/*
  app.all("/api/*", (c) => {
    const pathname = c.req.path;
    for (const route of routeMethods.values()) {
      if (route.pattern.test(pathname) && !route.methods.has(c.req.method)) {
        return jsonError(c, 405, "bad_request", "当前接口不支持该 HTTP 方法");
      }
    }
    return jsonError(c, 404, "not_found", "API 路径不存在");
  });

  // Non-API routes fall through to Cloudflare Workers Static Assets (SPA admin console).
  app.all("*", async (c) => {
    if (c.env.ASSETS) {
      return c.env.ASSETS.fetch(c.req.raw);
    }
    c.header("Cache-Control", "no-store");
    return c.html(WEB_UNAVAILABLE_HTML, 503);
  });

  app.onError((err, c) => {
    console.error(
      JSON.stringify({
        message: "unhandled_error",
        method: c.req.method,
        path: c.req.path,
        error: err instanceof Error ? err.message : String(err),
      })
    );
    return jsonError(c, 500, "internal_error", "服务器内部错误");
  });

  return app;
}
