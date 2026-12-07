# YG VPN Control Plane (`worker/`)

基于 **Cloudflare Workers + Hono + TypeScript + `@neondatabase/serverless` + Workers Static Assets** 的 YG VPN 唯一控制面与 Glisse 管理后台（`./web`）。

本服务直接连接共享的 **Neon PostgreSQL** 数据库（9 张核心表：`admins`、`admin_sessions`、`users`、`nodes`、`user_nodes`、`devices`、`traffic_usage_monthly`、`app_cache`、`audit_logs`），为 macOS 客户端与 Web 管理后台提供全部 `/api/v1/*` 接口，并通过同源 Workers Static Assets 托管管理后台静态资源。

## 核心架构与数据表

### Neon PostgreSQL 9 张表

| 表名 | 用途 |
|---|---|
| `admins` | 管理后台管理员账号（与 VPN 用户完全隔离，禁止直接登录 macOS VPN 客户端） |
| `admin_sessions` | 管理员不透明会话令牌（`ygas_` 前缀，库内仅存 SHA-256 hex，支持 7 天滑动续期与即时吊销） |
| `users` | macOS VPN 客户端用户账号（设备配额 `max_devices`、过期时间 `expires_at`、同步版本 `sync_version`、内置动物头像编号 `avatar_id`） |
| `nodes` | VPN 节点配置、地区、协议、状态（`online` / `maintenance` / `offline`）、月流量配额 `monthly_quota_bytes`（默认 1 TB）、WireGuard / 附加代理 YAML / SSH 中继 |
| `user_nodes` | 用户与节点的授权及默认节点绑定关系 |
| `devices` | 已登录 macOS 设备记录、隧道 IP 与 Refresh Token SHA-256 哈希 |
| `traffic_usage_monthly` | 按自然月（`Asia/Shanghai` UTC+8 `YYYY-MM`）按节点/用户/设备汇总的上行与下行流量（`rx_bytes` / `tx_bytes`） |
| `app_cache` | PostgreSQL 轻量级缓存表（`bootstrap` / `client_sync` / `node_probe` 命名空间，读写异常时自动降级回源） |
| `audit_logs` | 管理员与客户端关键操作审计日志 |

> 扩展字段与 `traffic_usage_monthly` 表由 `worker/src/db.ts` 中的 `ensureExtendedSchema` 在每个 Worker isolate 首次处理 `/api/v1/*` 请求时幂等自动迁移，也提供独立 SQL 文件 `worker/schema/002_profile_avatar_traffic.sql` 供离线审计或手动执行。

### 认证与安全规范

1. **密码哈希**：
   - 新建账号与改密默认使用 Web Crypto 原生 `pbkdf2$sha256$100000$<raw-b64-salt>$<raw-b64-dk>`（低 Worker CPU 开销）。
   - 验证同时兼容历史 `scrypt$32768$8$1$<raw-b64-salt>$<raw-b64-dk>` 格式（基于 `nodejs_compat` 原生 `node:crypto.scrypt`）。
2. **管理后台会话（Web Admin）**：
   - 登录后在 `admin_sessions` 创建 `ygas_` 不透明会话，通过 `HttpOnly; SameSite=Lax` Cookie（`yg_vpn_admin_session`，HTTPS 下自动加 `Secure`）维持登录态，前端不在 `localStorage` / `sessionStorage` 存储管理员令牌。
   - 同时兼容旧版 HS256 `web-admin` Bearer JWT。
3. **macOS 客户端认证**：
   - Access JWT（HS256）：密钥优先读取 `YG_TOKEN_SECRET`，兼容回退 `JWT_SECRET`（至少 16 字节），Claims 为 `{"sub","usr","adm","did"?,"typ":"macos"|"web-admin","iat","exp","jti"}`。
   - Refresh Token：格式 `ygr1.<expUnix>.<random32-b64url>.<hmac-b64url>`，每次刷新执行单次轮换，`devices.refresh_token_hash` 仅存 `sha256(token)` 小写 hex。
4. **节点 Peer 推送（可选）**：
   - 当同时配置 `NODE_AGENT_URL` 与 `NODE_AGENT_SECRET` 时，设备登录携带 `wgPublicKey` 或设备/账号被吊销时，异步发送 HMAC-SHA256 签名请求（`X-YG-Timestamp` / `X-YG-Nonce` / `X-YG-Signature`）；未配置时静默跳过，不影响主流程。

## 环境变量与 Secrets

严禁在 `wrangler.jsonc` 或源码中硬编码任何数据库 URL、密码或密钥。

### 生产环境（通过 `wrangler secret put` 注入）

```sh
cd worker

# 必需：Neon PostgreSQL 连接串
npx wrangler secret put DATABASE_URL

# 必需：JWT 与 Refresh Token 签名密钥（优先读 YG_TOKEN_SECRET，兼容回退 JWT_SECRET）
npx wrangler secret put YG_TOKEN_SECRET

# 可选（仅当 Neon admins 表为空且希望通过 HTTP 首次初始化管理员时）：
npx wrangler secret put ADMIN_BOOTSTRAP_TOKEN
npx wrangler secret put ADMIN_BOOTSTRAP_PASSWORD

# 可选（仅启用节点侧 Peer 自动推送时）：
npx wrangler secret put NODE_AGENT_URL
npx wrangler secret put NODE_AGENT_SECRET
```

### 本地开发

复制 `.dev.vars.example` 为 `.dev.vars` 并填入本地/测试凭证（`.dev.vars` 已加入 `.gitignore`）：

```sh
cd worker
cp .dev.vars.example .dev.vars
chmod 600 .dev.vars
```

## 管理员账号初始化

- **复用 Neon 已有管理员（推荐）**：如果共享 Neon 数据库的 `admins` 表已有管理员记录，直接配置 `DATABASE_URL` 与 `YG_TOKEN_SECRET` 即可登录管理后台。
- **空库首次初始化（`POST /api/v1/admin/bootstrap-init`）**：当且仅当 `admins` 表为空且配置了至少 16 位的 `ADMIN_BOOTSTRAP_TOKEN` 时，可幂等创建首位管理员；`admins` 表非空时返回 `409 already_initialized`：

```sh
curl -X POST https://<your-worker-domain>/api/v1/admin/bootstrap-init \
  -H "Content-Type: application/json" \
  -H "X-Bootstrap-Token: <ADMIN_BOOTSTRAP_TOKEN>" \
  -d '{"username":"admin","email":"admin@example.com","password":"<strong-password>"}'
```

初始化完成后建议移除临时 secret：`npx wrangler secret delete ADMIN_BOOTSTRAP_TOKEN`。

## API 路由一览

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET` | `/api/v1/health` | 数据库连通性与延迟探活 |
| `POST` | `/api/v1/auth/login` | macOS 客户端 / Web 管理员登录（连续失败 5 次锁 15 分钟） |
| `POST` | `/api/v1/auth/refresh` | macOS Refresh Token 单次轮换 |
| `POST` | `/api/v1/auth/logout` | 注销当前管理员会话（清 Cookie）或吊销当前客户端设备 |
| `GET` | `/api/v1/client/sync` | 同步账号已授权且非 `offline` 节点、活跃设备及实时当月流量/配额汇总（节点配置由 `app_cache` 加速） |
| `PATCH` | `/api/v1/client/profile` | 客户端自助修改用户名（唯一性校验）与内置头像编号（`""` 或 `A01`–`A30`） |
| `POST` | `/api/v1/client/password` | 客户端校验原密码后改密，保留当前设备在线并自动吊销该账号下其他活跃设备 |
| `POST` | `/api/v1/client/traffic` | 客户端按授权节点上报流量增量（`rxDelta` / `txDelta`），返回当月账号与节点流量汇总 |
| `DELETE` | `/api/v1/client/devices/:id` | 客户端自助吊销设备 |
| `POST` | `/api/v1/admin/bootstrap-init` | 仅 `admins` 表为空时幂等创建首位管理员 |
| `GET` | `/api/v1/admin/bootstrap` | 管理后台首屏聚合数据（含当月全站/节点/账号/设备流量与配额告警统计，支持 `?refresh=1`） |
| `GET/POST/PATCH/DELETE` | `/api/v1/admin/admins(/:id)` | 管理员账号管理（禁止自禁用、自删除及移除最后活跃管理员） |
| `POST/PATCH/DELETE` | `/api/v1/admin/accounts(/:id)` | VPN 用户增改删（含内置头像 `avatarId`）、重置密码、停用自动吊销设备 |
| `PUT/DELETE` | `/api/v1/admin/accounts/:id/nodes/:nodeId` | 授权/撤销用户节点（递增 `sync_version`） |
| `DELETE` | `/api/v1/admin/accounts/:id/devices/:deviceId` | 管理员即时吊销指定设备 |
| `GET/POST/PATCH/DELETE` | `/api/v1/admin/nodes(/:id)` | 节点增查改删（含月流量配额 `monthlyQuotaBytes` 与当月用量，`GET /:id?includeConfig=1` 查看完整配置） |
| `GET` | `/api/v1/admin/nodes/:id/deploy-script` | 生成 Ubuntu 24.04 WireGuard 节点一键初始化脚本（支持 `?format=sh`） |
| `GET/DELETE` | `/api/v1/admin/sessions(/:id)` | 查看活跃管理员会话与强制下线指定会话 |
| `GET` | `/api/v1/admin/cache/stats` | 查看 `app_cache` 命名空间统计与活跃管理员会话数 |
| `DELETE` | `/api/v1/admin/cache` | 清理全量或指定 `?namespace=` 缓存 |
| `GET` | `/api/v1/admin/audit` | 审计日志查询（`limit` 默认 50，上限 200） |

非 `/api/*` 请求交由 Workers Static Assets（`./web`）按 SPA 模式托管管理后台静态页面。

## 验证、本地调试与部署

```sh
cd worker

# 类型检查
npx tsc --noEmit

# 运行全量离线单元测试（mock Neon 9 张表，零外部依赖）
npm test

# 本地调试
npx wrangler dev

# 部署到 Cloudflare Workers（确认 ./web 静态文件与 secrets 已就绪）
npx wrangler deploy
```
