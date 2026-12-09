import type { Context } from "hono";
import { hashSessionToken, randomHex } from "../crypto.js";
import {
  CACHE_NS_BOOTSTRAP,
  CACHE_NS_CLIENT_SYNC,
  CACHE_NS_NODE_ENROLL,
  NODE_SELECT_COLS,
  currentPeriodMonth,
  isUniqueViolation,
  nodeToAdminView,
  pgCacheInvalidateNamespaces,
  writeAuditLog,
} from "../db.js";
import {
  TxAbortError,
  getBooleanField,
  getIntField,
  getStringField,
  jsonError,
  jsonOk,
  readJsonObject,
} from "../http.js";
import type { AdminNodeView, NodeRow, WorkerEnv } from "../types.js";
import {
  extractWGAddressIPv4,
  extractWGEndpoint,
  inferProtocols,
  normalizeRegionCode,
  slugifyNodeId,
  stripBom,
  trimOptionalString,
  validateNodeId,
  validateWireGuardConfig,
} from "../validation.js";
import { authenticateAdmin, type RuntimeServices } from "./auth-client.js";

const NODE_ENROLL_TTL_SEC = 600;
const NODE_ENROLL_PREFIX = "ygen_";

interface NodeEnrollPayload {
  nodeId: string;
  name: string;
  regionCode: string;
  serverLabel: string;
  sortOrder: number;
  allowOverwrite: boolean;
  createdByAdminId: string;
  createdByAdminName: string;
}

export function sanitizeShellLiteral(raw: string, fallback: string): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9._:/\-[\]]+/g, "").slice(0, 96);
  return cleaned || fallback;
}

export function buildServerDeployScript(params: {
  nodeId: string;
  nodeName: string;
  port: number;
  subnetPrefix: string;
  endpointHost: string;
  registerUrl?: string;
  enrollToken?: string;
}): string {
  const safeId = sanitizeShellLiteral(params.nodeId, "yg-node");
  const safePort =
    Number.isInteger(params.port) && params.port >= 1 && params.port <= 65535
      ? params.port
      : 51820;
  const safePrefix = /^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(params.subnetPrefix)
    ? params.subnetPrefix
    : "10.66.68";
  const safeHost = sanitizeShellLiteral(params.endpointHost, "");
  const safeLabel =
    params.nodeName.replace(/[\r\n`$"\\]/g, "").slice(0, 48) || safeId;
  const safeRegUrl = params.registerUrl
    ? params.registerUrl.replace(/[^a-zA-Z0-9._:/?&=%-]+/g, "")
    : "";
  const safeToken = params.enrollToken
    ? params.enrollToken.replace(/[^a-zA-Z0-9_-]+/g, "")
    : "";

  const autoRegisterBlock =
    safeRegUrl && safeToken
      ? `
REGISTER_URL='${safeRegUrl}'
ENROLL_TOKEN='${safeToken}'
echo "正在自动注册到 YG VPN 控制面..."
PAYLOAD="$(python3 -c 'import json,sys; print(json.dumps({"exitIP":sys.argv[1],"endpointHost":sys.argv[2],"endpointPort":int(sys.argv[3]),"wireGuardConfig":open(sys.argv[4]).read()}))' "\${PUBLIC_IPV4:-}" "\${ENDPOINT_HOST}" "\${WG_PORT}" "\${CLIENT_CONF}")"
if curl -fsS --max-time 15 -X POST "\${REGISTER_URL}" -H "Authorization: Bearer \${ENROLL_TOKEN}" -H "Content-Type: application/json" -d "\${PAYLOAD}" >/tmp/yg-register.out; then
  echo "自动注册成功，可刷新后台「节点」页查看并分配给用户。"
else
  echo "自动注册失败（可手动复制上方客户端配置粘贴到后台）。" >&2
fi
rm -f /tmp/yg-register.out
`
      : "";

  return `#!/usr/bin/env bash
# YG VPN Server Bootstrap · ${safeLabel} (${safeId})
# Target: Ubuntu 24.04 LTS (root)
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 权限执行（sudo bash ...）" >&2
  exit 1
fi

NODE_ID='${safeId}'
WG_IFACE='wg0'
WG_PORT='${safePort}'
WG_PREFIX='${safePrefix}'
PREFERRED_HOST='${safeHost}'

if [ -f "/etc/wireguard/\${WG_IFACE}.conf" ]; then
  echo "检测到 /etc/wireguard/\${WG_IFACE}.conf 已存在，为避免覆盖现有配置已中止。" >&2
  echo "如需重装请先备份：mv /etc/wireguard/\${WG_IFACE}.conf /etc/wireguard/\${WG_IFACE}.conf.bak" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq wireguard wireguard-tools iptables iproute2 curl python3

cat >/etc/sysctl.d/99-yg-vpn.conf <<'SYSCTL'
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=1
SYSCTL
sysctl --system >/dev/null

DEFAULT_IF="$(ip -4 route show default | awk 'NR==1{print $5}')"
if [ -z "\${DEFAULT_IF}" ]; then
  echo "无法自动识别默认出口网卡" >&2
  exit 1
fi

PUBLIC_IPV4="$(curl -4 -fsS --max-time 8 https://api.ipify.org 2>/dev/null || ip -4 -o addr show dev "\${DEFAULT_IF}" scope global | awk '{print $4}' | cut -d/ -f1 | head -n1)"
PUBLIC_IPV6="$(curl -6 -fsS --max-time 8 https://api6.ipify.org 2>/dev/null || ip -6 -o addr show dev "\${DEFAULT_IF}" scope global | awk '{print $4}' | cut -d/ -f1 | head -n1 || true)"

umask 077
mkdir -p /etc/wireguard
SERVER_PRIV="$(wg genkey)"
SERVER_PUB="$(printf '%s' "\${SERVER_PRIV}" | wg pubkey)"
CLIENT_PRIV="$(wg genkey)"
CLIENT_PUB="$(printf '%s' "\${CLIENT_PRIV}" | wg pubkey)"

cat >"/etc/wireguard/\${WG_IFACE}.conf" <<WGCONF
[Interface]
Address = \${WG_PREFIX}.1/24
ListenPort = \${WG_PORT}
PrivateKey = \${SERVER_PRIV}
SaveConfig = false
PostUp = iptables -t nat -A POSTROUTING -s \${WG_PREFIX}.0/24 -o \${DEFAULT_IF} -j MASQUERADE; iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; iptables -t mangle -A FORWARD -i wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu; iptables -t mangle -A FORWARD -o wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
PostDown = iptables -t nat -D POSTROUTING -s \${WG_PREFIX}.0/24 -o \${DEFAULT_IF} -j MASQUERADE; iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; iptables -t mangle -D FORWARD -i wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu; iptables -t mangle -D FORWARD -o wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

[Peer]
PublicKey = \${CLIENT_PUB}
AllowedIPs = \${WG_PREFIX}.2/32
WGCONF

chmod 600 "/etc/wireguard/\${WG_IFACE}.conf"
systemctl enable --now "wg-quick@\${WG_IFACE}"

if [ -n "\${PREFERRED_HOST}" ]; then
  ENDPOINT_HOST="\${PREFERRED_HOST}"
  case "\${PREFERRED_HOST}" in
    *:*) ENDPOINT="[\${PREFERRED_HOST}]:\${WG_PORT}" ;;
    *)   ENDPOINT="\${PREFERRED_HOST}:\${WG_PORT}" ;;
  esac
elif [ -n "\${PUBLIC_IPV4}" ]; then
  ENDPOINT_HOST="\${PUBLIC_IPV4}"
  ENDPOINT="\${PUBLIC_IPV4}:\${WG_PORT}"
elif [ -n "\${PUBLIC_IPV6}" ]; then
  ENDPOINT_HOST="\${PUBLIC_IPV6}"
  ENDPOINT="[\${PUBLIC_IPV6}]:\${WG_PORT}"
else
  echo "无法自动检测公网 IPv4/IPv6 地址，请显式指定 Endpoint 地址。" >&2
  exit 1
fi

CLIENT_CONF="/root/yg-vpn-\${NODE_ID}-client.conf"
cat >"\${CLIENT_CONF}" <<CLICONF
[Interface]
PrivateKey = \${CLIENT_PRIV}
Address = \${WG_PREFIX}.2/32
DNS = 1.1.1.1, 8.8.8.8
MTU = 1280

[Peer]
PublicKey = \${SERVER_PUB}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = \${ENDPOINT}
PersistentKeepalive = 25
CLICONF
chmod 600 "\${CLIENT_CONF}"

echo "============================================================"
echo "YG VPN 节点部署完成"
echo "出口 IPv4 : \${PUBLIC_IPV4:-未检测到}"
echo "出口 IPv6 : \${PUBLIC_IPV6:-未检测到}"
echo "服务端公钥: \${SERVER_PUB}"
echo "客户端配置已保存至: \${CLIENT_CONF}"
echo "----------- 客户端配置 -----------"
cat "\${CLIENT_CONF}"
echo "------------------------------------------------------------"
${autoRegisterBlock}`;
}

// GET /api/v1/admin/nodes/deploy-template
export async function handleAdminGetNodeDeployTemplate(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const rawId = (c.req.query("id") ?? "").trim();
  const nodeId = sanitizeShellLiteral(rawId, "yg-node");
  const nodeName = (c.req.query("name") ?? "").trim() || nodeId;
  const rawPort = Number(c.req.query("port") ?? 51820);
  const port =
    Number.isInteger(rawPort) && rawPort >= 1 && rawPort <= 65535
      ? rawPort
      : 51820;
  const queryPrefix = (c.req.query("subnetPrefix") ?? "").trim();
  const subnetPrefix = /^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(queryPrefix)
    ? queryPrefix
    : "10.66.68";
  const endpointHost = (c.req.query("endpointHost") ?? "").trim();

  const script = buildServerDeployScript({
    nodeId,
    nodeName,
    port,
    subnetPrefix,
    endpointHost,
  });
  const filename = `yg-vpn-deploy-${sanitizeShellLiteral(nodeId, "node")}.sh`;

  if (c.req.query("format") === "sh") {
    return new Response(script, {
      status: 200,
      headers: {
        "Content-Type": "text/x-shellscript; charset=utf-8",
        "Content-Disposition": `attachment; filename="${filename}"`,
        "Cache-Control": "no-store",
      },
    });
  }

  return jsonOk(
    c,
    {
      filename,
      nodeId,
      port,
      subnetPrefix,
      endpointHost,
      script,
    },
    200
  );
}

// POST /api/v1/admin/nodes/enroll-token
export async function handleAdminCreateNodeEnrollToken(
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

  const name = (getStringField(req, "name") ?? "").trim() || "新服务器";
  const regionCode = normalizeRegionCode(getStringField(req, "regionCode") ?? "SG");
  const serverLabel = (getStringField(req, "serverLabel") ?? "").trim() || name;
  const rawPort = getIntField(req, "port") ?? 51820;
  if (rawPort < 1 || rawPort > 65535) {
    return jsonError(c, 400, "bad_request", "端口有效范围为 1–65535");
  }
  const rawPrefix = (getStringField(req, "subnetPrefix") ?? "").trim();
  const subnetPrefix = /^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(rawPrefix)
    ? rawPrefix
    : "10.66.68";
  const endpointHost = (getStringField(req, "endpointHost") ?? "").trim();
  const sortOrder = getIntField(req, "sortOrder") ?? 20;
  const allowOverwrite = getBooleanField(req, "allowOverwrite") === true;

  const db = services.getDb();

  let nodeId = (getStringField(req, "id") ?? "").trim();
  let autoSlug = false;
  if (nodeId) {
    const err = validateNodeId(nodeId);
    if (err) {
      return jsonError(c, 400, "bad_request", err);
    }
  } else {
    autoSlug = true;
    const slug = slugifyNodeId(name);
    if (slug === "node" || /^\d+(?:-\d+)*$/.test(slug)) {
      const regionPrefix = regionCode.toLowerCase().replace(/[^a-z0-9]+/g, "");
      const suffix = slug === "node" ? "node" : `node-${slug}`;
      nodeId = (regionPrefix ? `${regionPrefix}-${suffix}` : suffix).slice(0, 56);
    } else {
      nodeId = slug.slice(0, 56);
    }
  }

  if (autoSlug) {
    const existsRes = await db
      .query<{ id: string }>(`SELECT id FROM nodes WHERE id = $1`, [nodeId])
      .catch(() => ({ rows: [] as { id: string }[], rowCount: 0 }));
    if (existsRes.rows.length > 0) {
      nodeId = `${nodeId}-${randomHex(3)}`;
    }
  }

  const token = `${NODE_ENROLL_PREFIX}${randomHex(24)}`;
  const cacheKey = `node:enroll:${hashSessionToken(token)}`;
  const payload: NodeEnrollPayload = {
    nodeId,
    name,
    regionCode,
    serverLabel,
    sortOrder,
    allowOverwrite,
    createdByAdminId: auth.admin.id,
    createdByAdminName: auth.admin.username,
  };

  // shortcut: reuse app_cache for 10-minute one-time enroll tokens; full cache purge invalidates unused tokens.
  try {
    await db.query(
      `INSERT INTO app_cache (cache_key, namespace, payload, expires_at, updated_at)
       VALUES ($1, $2, $3::jsonb, NOW() + ($4::int * INTERVAL '1 second'), NOW())
       ON CONFLICT (cache_key) DO UPDATE
       SET namespace = EXCLUDED.namespace,
           payload = EXCLUDED.payload,
           expires_at = EXCLUDED.expires_at,
           updated_at = NOW()`,
      [cacheKey, CACHE_NS_NODE_ENROLL, JSON.stringify(payload), NODE_ENROLL_TTL_SEC]
    );
    await writeAuditLog(db, {
      actorUserId: auth.admin.id,
      actorType: "admin",
      actorName: auth.admin.username,
      action: "admin.node_enroll_created",
      targetType: "node",
      targetId: nodeId,
      detail: { name, regionCode, port: rawPort, allowOverwrite },
    });
  } catch {
    return jsonError(c, 500, "internal_error", "签发节点注册令牌失败");
  }

  const origin = new URL(c.req.url).origin;
  const registerUrl = `${origin}/api/v1/nodes/register`;
  const script = buildServerDeployScript({
    nodeId,
    nodeName: name,
    port: rawPort,
    subnetPrefix,
    endpointHost,
    registerUrl,
    enrollToken: token,
  });
  const filename = `yg-vpn-deploy-${sanitizeShellLiteral(nodeId, "node")}.sh`;

  return jsonOk(
    c,
    {
      token,
      expiresIn: NODE_ENROLL_TTL_SEC,
      registerUrl,
      filename,
      nodeId,
      name,
      regionCode,
      serverLabel,
      port: rawPort,
      subnetPrefix,
      endpointHost,
      allowOverwrite,
      script,
    },
    201
  );
}

// POST /api/v1/nodes/register (one-time Bearer enroll token, no admin cookie)
export async function handleNodeRegisterByToken(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const authHeader = (c.req.header("Authorization") ?? "").trim();
  const token = authHeader.toLowerCase().startsWith("bearer ")
    ? authHeader.slice(7).trim()
    : "";
  if (!token.startsWith(NODE_ENROLL_PREFIX) || token.length < 24) {
    return jsonError(c, 401, "unauthorized", "无效或缺失节点注册令牌");
  }

  const parsed = await readJsonObject(c, false);
  if (!parsed.ok) {
    return jsonError(c, 400, "bad_request", parsed.error);
  }
  const req = parsed.data;

  const wgConfig = stripBom(getStringField(req, "wireGuardConfig") ?? "").trim();
  if (!wgConfig) {
    return jsonError(c, 400, "bad_request", "缺少 WireGuard 配置");
  }
  const wgErr = validateWireGuardConfig(wgConfig);
  if (wgErr) {
    return jsonError(c, 400, "bad_request", wgErr);
  }

  const ep = extractWGEndpoint(wgConfig);
  const endpointHost =
    trimOptionalString(getStringField(req, "endpointHost")) ?? (ep.host || null);
  const rawPort = getIntField(req, "endpointPort");
  const endpointPort: number | null =
    rawPort !== undefined && rawPort >= 1 && rawPort <= 65535
      ? rawPort
      : ep.port > 0
        ? ep.port
        : null;
  const exitIP =
    (getStringField(req, "exitIP") ?? "").trim() ||
    (endpointHost && /^\d{1,3}(\.\d{1,3}){3}$/.test(endpointHost)
      ? endpointHost
      : "");
  const cacheKey = `node:enroll:${hashSessionToken(token)}`;
  const db = services.getDb();

  type EnrollOutcome =
    | { kind: "invalid_token" }
    | {
        kind: "ok";
        node: AdminNodeView;
        audit: {
          actorUserId: string | null;
          actorName: string;
          targetId: string;
          detail: Record<string, unknown>;
        };
      };

  let outcome: EnrollOutcome;
  try {
    outcome = await db.withTransaction<EnrollOutcome>(async (tx) => {
      const consumed = await tx.query<{ payload: unknown }>(
        `DELETE FROM app_cache
         WHERE cache_key = $1 AND namespace = $2 AND expires_at > NOW()
         RETURNING payload`,
        [cacheKey, CACHE_NS_NODE_ENROLL]
      );
      const row = consumed.rows[0];
      if (!row) {
        return { kind: "invalid_token" };
      }

      const meta = (
        typeof row.payload === "string" ? JSON.parse(row.payload) : row.payload
      ) as NodeEnrollPayload;
      const nodeId = meta.nodeId;
      const name = (getStringField(req, "name") ?? "").trim() || meta.name;
      const regionCode = normalizeRegionCode(
        getStringField(req, "regionCode") ?? meta.regionCode
      );
      const serverLabel =
        (getStringField(req, "serverLabel") ?? "").trim() || meta.serverLabel;
      const allowOverwrite = meta.allowOverwrite === true;

      const existingRes = await tx.query<NodeRow>(
        `SELECT ${NODE_SELECT_COLS} FROM nodes WHERE id = $1`,
        [nodeId]
      );
      const existing = existingRes.rows[0];
      if (existing && !allowOverwrite) {
        throw new TxAbortError(
          409,
          "node_exists",
          `节点 ID "${nodeId}" 已存在，如需覆盖请重新签发并开启 allowOverwrite`
        );
      }

      const protocols = inferProtocols(
        wgConfig,
        allowOverwrite ? (existing?.extra_proxies_yaml ?? null) : null,
        allowOverwrite ? (existing?.protocol_type ?? null) : null
      );

      let saved: NodeRow;
      if (allowOverwrite) {
        const upRes = await tx.query<NodeRow>(
          `INSERT INTO nodes (
             id, name, region_code, server_label, exit_ip, status, latency_ms,
             protocols, wireguard_config, extra_proxies_yaml, protocol_type,
             endpoint_host, endpoint_port, relay_json, sort_order
           )
           VALUES ($1,$2,$3,$4,$5,'online',NULL,$6,$7,NULL,NULL,$8,$9,NULL,$10)
           ON CONFLICT (id) DO UPDATE
           SET name = EXCLUDED.name,
               region_code = EXCLUDED.region_code,
               server_label = EXCLUDED.server_label,
               exit_ip = EXCLUDED.exit_ip,
               status = 'online',
               protocols = EXCLUDED.protocols,
               wireguard_config = EXCLUDED.wireguard_config,
               endpoint_host = EXCLUDED.endpoint_host,
               endpoint_port = EXCLUDED.endpoint_port,
               updated_at = NOW()
           RETURNING ${NODE_SELECT_COLS}`,
          [
            nodeId,
            name,
            regionCode,
            serverLabel,
            exitIP,
            protocols,
            wgConfig,
            endpointHost,
            endpointPort,
            meta.sortOrder ?? 20,
          ]
        );
        saved = upRes.rows[0]!;
      } else {
        const insRes = await tx.query<NodeRow>(
          `INSERT INTO nodes (
             id, name, region_code, server_label, exit_ip, status, latency_ms,
             protocols, wireguard_config, extra_proxies_yaml, protocol_type,
             endpoint_host, endpoint_port, relay_json, sort_order
           )
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
           RETURNING ${NODE_SELECT_COLS}`,
          [
            nodeId,
            name,
            regionCode,
            serverLabel,
            exitIP,
            "online",
            null,
            protocols,
            wgConfig,
            null,
            null,
            endpointHost,
            endpointPort,
            null,
            meta.sortOrder ?? 20,
          ]
        );
        saved = insRes.rows[0]!;
      }

      await tx.query(
        `UPDATE users
         SET sync_version = sync_version + 1, updated_at = NOW()
         WHERE id IN (SELECT user_id FROM user_nodes WHERE node_id = $1)`,
        [nodeId]
      );

      return {
        kind: "ok",
        node: nodeToAdminView(saved, 0, undefined, currentPeriodMonth(services.now())),
        audit: {
          actorUserId: meta.createdByAdminId || null,
          actorName: meta.createdByAdminName || "node-enroll",
          targetId: nodeId,
          detail: {
            name,
            regionCode,
            exitIP,
            endpointHost,
            endpointPort,
            allowOverwrite,
          },
        },
      };
    });
  } catch (err) {
    if (err instanceof TxAbortError) {
      return jsonError(c, err.status, err.code, err.errorMessage);
    }
    if (isUniqueViolation(err)) {
      return jsonError(c, 409, "node_exists", "节点 ID 已存在，禁止覆盖");
    }
    return jsonError(c, 500, "internal_error", "自动注册节点失败");
  }

  if (outcome.kind === "invalid_token") {
    return jsonError(c, 401, "unauthorized", "注册令牌无效、已过期或已被使用");
  }

  await writeAuditLog(db, {
    actorUserId: outcome.audit.actorUserId,
    actorType: "admin",
    actorName: outcome.audit.actorName,
    action: "admin.node_enrolled",
    targetType: "node",
    targetId: outcome.audit.targetId,
    detail: outcome.audit.detail,
  });

  await pgCacheInvalidateNamespaces(db, [
    CACHE_NS_BOOTSTRAP,
    CACHE_NS_CLIENT_SYNC,
  ]);

  return jsonOk(c, { ok: true, node: outcome.node }, 201);
}

// GET /api/v1/admin/nodes/:id/deploy-script
export async function handleAdminGetNodeDeployScript(
  c: Context<{ Bindings: WorkerEnv }>,
  services: RuntimeServices
): Promise<Response> {
  const auth = await authenticateAdmin(c, services);
  if (!auth.ok) {
    return auth.response;
  }

  const nodeId = (c.req.param("id") ?? "").trim();
  const nodeIdErr = validateNodeId(nodeId);
  if (nodeIdErr) {
    return jsonError(c, 400, "bad_request", nodeIdErr);
  }

  const db = services.getDb();
  try {
    const res = await db.query<NodeRow>(
      `SELECT ${NODE_SELECT_COLS} FROM nodes WHERE id = $1`,
      [nodeId]
    );
    const row = res.rows[0];
    if (!row) {
      return jsonError(c, 404, "not_found", "节点不存在");
    }

    const rawPort = Number(c.req.query("port") ?? row.endpoint_port ?? 51820);
    const port =
      Number.isInteger(rawPort) && rawPort >= 1 && rawPort <= 65535
        ? rawPort
        : 51820;

    const existingAddr = extractWGAddressIPv4(row.wireguard_config ?? "");
    const derivedPrefix = existingAddr ? existingAddr.join(".") : "10.66.68";
    const queryPrefix = (c.req.query("subnetPrefix") ?? "").trim();
    const subnetPrefix = /^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(queryPrefix)
      ? queryPrefix
      : derivedPrefix;

    const endpointHost = (
      c.req.query("endpointHost") ??
      row.endpoint_host ??
      row.exit_ip ??
      ""
    ).trim();

    const script = buildServerDeployScript({
      nodeId: row.id,
      nodeName: row.name,
      port,
      subnetPrefix,
      endpointHost,
    });
    const filename = `yg-vpn-deploy-${sanitizeShellLiteral(row.id, "node")}.sh`;

    if (c.req.query("format") === "sh") {
      return new Response(script, {
        status: 200,
        headers: {
          "Content-Type": "text/x-shellscript; charset=utf-8",
          "Content-Disposition": `attachment; filename="${filename}"`,
          "Cache-Control": "no-store",
        },
      });
    }

    return jsonOk(
      c,
      {
        nodeId: row.id,
        filename,
        port,
        subnetPrefix,
        endpointHost,
        script,
      },
      200
    );
  } catch {
    return jsonError(c, 500, "internal_error", "生成部署脚本失败");
  }
}
