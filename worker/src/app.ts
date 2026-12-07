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

const KNOWN_API_METHODS: ReadonlyArray<{
  pattern: RegExp;
  methods: ReadonlySet<string>;
}> = [
  { pattern: /^\/api\/v1\/health$/, methods: new Set(["GET"]) },
  { pattern: /^\/api\/v1\/auth\/login$/, methods: new Set(["POST"]) },
  { pattern: /^\/api\/v1\/auth\/refresh$/, methods: new Set(["POST"]) },
  { pattern: /^\/api\/v1\/auth\/logout$/, methods: new Set(["POST"]) },
  { pattern: /^\/api\/v1\/client\/sync$/, methods: new Set(["GET"]) },
  { pattern: /^\/api\/v1\/client\/release$/, methods: new Set(["GET"]) },
  { pattern: /^\/api\/v1\/client\/releases$/, methods: new Set(["GET"]) },
  {
    pattern: /^\/api\/v1\/client\/release\/download\/[^/]+$/,
    methods: new Set(["GET", "HEAD"]),
  },
  { pattern: /^\/api\/v1\/client\/profile$/, methods: new Set(["PATCH"]) },
  { pattern: /^\/api\/v1\/client\/password$/, methods: new Set(["POST"]) },
  { pattern: /^\/api\/v1\/client\/traffic$/, methods: new Set(["POST"]) },
  { pattern: /^\/api\/v1\/client\/devices\/[^/]+$/, methods: new Set(["DELETE"]) },
  { pattern: /^\/api\/v1\/admin\/bootstrap-init$/, methods: new Set(["POST"]) },
  { pattern: /^\/api\/v1\/admin\/bootstrap$/, methods: new Set(["GET"]) },
  { pattern: /^\/api\/v1\/admin\/admins$/, methods: new Set(["GET", "POST"]) },
  { pattern: /^\/api\/v1\/admin\/admins\/[^/]+$/, methods: new Set(["PATCH", "DELETE"]) },
  { pattern: /^\/api\/v1\/admin\/accounts$/, methods: new Set(["POST"]) },
  { pattern: /^\/api\/v1\/admin\/accounts\/[^/]+$/, methods: new Set(["PATCH", "DELETE"]) },
  {
    pattern: /^\/api\/v1\/admin\/accounts\/[^/]+\/nodes\/[^/]+$/,
    methods: new Set(["PUT", "DELETE"]),
  },
  {
    pattern: /^\/api\/v1\/admin\/accounts\/[^/]+\/subscriptions\/[^/]+$/,
    methods: new Set(["PUT", "DELETE"]),
  },
  {
    pattern: /^\/api\/v1\/admin\/accounts\/[^/]+\/devices\/[^/]+$/,
    methods: new Set(["DELETE"]),
  },
  { pattern: /^\/api\/v1\/admin\/subscriptions$/, methods: new Set(["GET", "POST"]) },
  {
    pattern: /^\/api\/v1\/admin\/subscriptions\/[^/]+$/,
    methods: new Set(["GET", "PATCH", "DELETE"]),
  },
  {
    pattern: /^\/api\/v1\/admin\/subscriptions\/[^/]+\/refresh$/,
    methods: new Set(["POST"]),
  },
  {
    pattern: /^\/api\/v1\/admin\/subscriptions\/[^/]+\/nodes$/,
    methods: new Set(["GET"]),
  },
  {
    pattern: /^\/api\/v1\/admin\/subscriptions\/[^/]+\/probe$/,
    methods: new Set(["POST"]),
  },
  { pattern: /^\/api\/v1\/nodes\/register$/, methods: new Set(["POST"]) },
  { pattern: /^\/api\/v1\/admin\/nodes$/, methods: new Set(["GET", "POST"]) },
  {
    pattern: /^\/api\/v1\/admin\/nodes\/deploy-template$/,
    methods: new Set(["GET"]),
  },
  {
    pattern: /^\/api\/v1\/admin\/nodes\/enroll-token$/,
    methods: new Set(["POST"]),
  },
  {
    pattern: /^\/api\/v1\/admin\/nodes\/[^/]+$/,
    methods: new Set(["GET", "PATCH", "DELETE"]),
  },
  {
    pattern: /^\/api\/v1\/admin\/nodes\/[^/]+\/deploy-script$/,
    methods: new Set(["GET"]),
  },
  {
    pattern: /^\/api\/v1\/admin\/nodes\/[^/]+\/probe$/,
    methods: new Set(["POST"]),
  },
  { pattern: /^\/api\/v1\/admin\/audit$/, methods: new Set(["GET"]) },
  { pattern: /^\/api\/v1\/admin\/sessions$/, methods: new Set(["GET"]) },
  { pattern: /^\/api\/v1\/admin\/sessions\/[^/]+$/, methods: new Set(["DELETE"]) },
  { pattern: /^\/api\/v1\/admin\/cache\/stats$/, methods: new Set(["GET"]) },
  { pattern: /^\/api\/v1\/admin\/cache$/, methods: new Set(["DELETE"]) },
  { pattern: /^\/api\/v1\/admin\/releases$/, methods: new Set(["GET", "POST"]) },
  {
    pattern: /^\/api\/v1\/admin\/releases\/github-latest$/,
    methods: new Set(["GET"]),
  },
  {
    pattern: /^\/api\/v1\/admin\/releases\/github-publish$/,
    methods: new Set(["POST"]),
  },
  {
    pattern: /^\/api\/v1\/admin\/releases\/[^/]+$/,
    methods: new Set(["PATCH", "DELETE"]),
  },
];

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
      if (corsOrigin === "*") {
        c.header("Access-Control-Allow-Origin", "*");
        c.header("Vary", "Origin");
        c.header(
          "Access-Control-Allow-Headers",
          "Authorization, Content-Type, X-Bootstrap-Token"
        );
        c.header(
          "Access-Control-Allow-Methods",
          "GET, POST, PUT, PATCH, DELETE, OPTIONS"
        );
      } else if (origin && origin === corsOrigin) {
        c.header("Access-Control-Allow-Origin", origin);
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

  // Client & auth routes
  app.get("/api/v1/health", withServices(handleHealth, { skipSchemaInit: true }));
  app.post("/api/v1/auth/login", withServices(handleLogin));
  app.post("/api/v1/auth/refresh", withServices(handleRefresh));
  app.post("/api/v1/auth/logout", withServices(handleLogout));
  app.get("/api/v1/client/sync", withServices(handleClientSync));
  app.get("/api/v1/client/release", withServices(handleClientGetRelease));
  app.get("/api/v1/client/releases", withServices(handleClientListReleases));
  app.on(
    ["GET", "HEAD"],
    "/api/v1/client/release/download/:filename",
    withServices(handleClientDownloadReleaseAsset, { skipSchemaInit: true })
  );
  app.patch("/api/v1/client/profile", withServices(handleClientUpdateProfile));
  app.post("/api/v1/client/password", withServices(handleClientChangePassword));
  app.post("/api/v1/client/traffic", withServices(handleClientReportTraffic));
  app.delete("/api/v1/client/devices/:id", withServices(handleClientRevokeDevice));

  // Admin routes
  app.post("/api/v1/admin/bootstrap-init", withServices(handleAdminBootstrapInit));
  app.get("/api/v1/admin/bootstrap", withServices(handleAdminBootstrap));
  app.get("/api/v1/admin/admins", withServices(handleAdminListAdmins));
  app.post("/api/v1/admin/admins", withServices(handleAdminCreateAdmin));
  app.patch("/api/v1/admin/admins/:id", withServices(handleAdminUpdateAdmin));
  app.delete("/api/v1/admin/admins/:id", withServices(handleAdminDeleteAdmin));
  app.post("/api/v1/admin/accounts", withServices(handleAdminCreateAccount));
  app.patch("/api/v1/admin/accounts/:id", withServices(handleAdminUpdateAccount));
  app.delete("/api/v1/admin/accounts/:id", withServices(handleAdminDeleteAccount));
  app.put(
    "/api/v1/admin/accounts/:id/nodes/:nodeId",
    withServices(handleAdminGrantAccountNode)
  );
  app.delete(
    "/api/v1/admin/accounts/:id/nodes/:nodeId",
    withServices(handleAdminRevokeAccountNode)
  );
  app.put(
    "/api/v1/admin/accounts/:id/subscriptions/:subId",
    withServices(handleAdminGrantAccountSubscription)
  );
  app.delete(
    "/api/v1/admin/accounts/:id/subscriptions/:subId",
    withServices(handleAdminRevokeAccountSubscription)
  );
  app.get(
    "/api/v1/admin/subscriptions",
    withServices(handleAdminListSubscriptions)
  );
  app.post(
    "/api/v1/admin/subscriptions",
    withServices(handleAdminCreateSubscription)
  );
  app.get(
    "/api/v1/admin/subscriptions/:id",
    withServices(handleAdminGetSubscription)
  );
  app.patch(
    "/api/v1/admin/subscriptions/:id",
    withServices(handleAdminUpdateSubscription)
  );
  app.post(
    "/api/v1/admin/subscriptions/:id/refresh",
    withServices(handleAdminRefreshSubscription)
  );
  app.get(
    "/api/v1/admin/subscriptions/:id/nodes",
    withServices(handleAdminListSubscriptionNodes)
  );
  app.post(
    "/api/v1/admin/subscriptions/:id/probe",
    withServices(handleAdminProbeSubscriptionNodes)
  );
  app.delete(
    "/api/v1/admin/subscriptions/:id",
    withServices(handleAdminDeleteSubscription)
  );
  app.delete(
    "/api/v1/admin/accounts/:id/devices/:deviceId",
    withServices(handleAdminRevokeAccountDevice)
  );
  app.post("/api/v1/nodes/register", withServices(handleNodeRegisterByToken));
  app.get("/api/v1/admin/nodes", withServices(handleAdminListNodes));
  app.post("/api/v1/admin/nodes", withServices(handleAdminCreateNode));
  app.get(
    "/api/v1/admin/nodes/deploy-template",
    withServices(handleAdminGetNodeDeployTemplate)
  );
  app.post(
    "/api/v1/admin/nodes/enroll-token",
    withServices(handleAdminCreateNodeEnrollToken)
  );
  app.get("/api/v1/admin/nodes/:id", withServices(handleAdminGetNode));
  app.get(
    "/api/v1/admin/nodes/:id/deploy-script",
    withServices(handleAdminGetNodeDeployScript)
  );
  app.post(
    "/api/v1/admin/nodes/:id/probe",
    withServices(handleAdminProbeNode)
  );
  app.patch("/api/v1/admin/nodes/:id", withServices(handleAdminUpdateNode));
  app.delete("/api/v1/admin/nodes/:id", withServices(handleAdminDeleteNode));
  app.get("/api/v1/admin/audit", withServices(handleAdminAudit));
  app.get("/api/v1/admin/sessions", withServices(handleAdminListSessions));
  app.delete("/api/v1/admin/sessions/:id", withServices(handleAdminRevokeSession));
  app.get("/api/v1/admin/cache/stats", withServices(handleAdminCacheStats));
  app.delete("/api/v1/admin/cache", withServices(handleAdminPurgeCache));
  app.get("/api/v1/admin/releases", withServices(handleAdminListReleases));
  app.get(
    "/api/v1/admin/releases/github-latest",
    withServices(handleAdminFetchGithubLatestRelease)
  );
  app.post(
    "/api/v1/admin/releases/github-publish",
    withServices(handleAdminPublishGithubRelease)
  );
  app.post("/api/v1/admin/releases", withServices(handleAdminPublishRelease));
  app.patch("/api/v1/admin/releases/:id", withServices(handleAdminUpdateRelease));
  app.delete("/api/v1/admin/releases/:id", withServices(handleAdminDeleteRelease));

  // Method-not-allowed & 404 JSON guards for /api/*
  app.all("/api/*", (c) => {
    const pathname = c.req.path;
    for (const route of KNOWN_API_METHODS) {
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
