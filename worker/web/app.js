(() => {
  "use strict";

  const LEGACY_TOKEN_KEYS = ["yg_vpn_admin_token", "yg_admin_access_token"];
  const SIGNOUT_BROADCAST_KEY = "yg_vpn_admin_signout_ts";
  const TAB_KEY = "yg_vpn_admin_tab";
  const URL_PARAMS = new URLSearchParams(window.location.search);
  const FORCE_DEMO = URL_PARAMS.get("demo") === "1";
  const STANDALONE_DEMO_FALLBACK = Boolean(window.__YG_STANDALONE_DEMO__);
  function resolveApiBase(raw) {
    const trimmed = String(raw || "").trim().replace(/\/+$/, "");
    if (!trimmed) return "";
    const isLocalDebug =
      window.location.protocol === "file:" ||
      window.location.hostname === "localhost" ||
      window.location.hostname === "127.0.0.1";
    try {
      const base = window.location.protocol === "file:" ? undefined : window.location.origin;
      const parsed = new URL(trimmed, base);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
      if (parsed.username || parsed.password) return "";
      if (!isLocalDebug && parsed.origin !== window.location.origin) return "";
      const cleanPath = parsed.pathname.replace(/\/+$/, "");
      if (trimmed.startsWith("/") && !trimmed.startsWith("//") && !trimmed.startsWith("/\\") && parsed.origin === window.location.origin) {
        return cleanPath;
      }
      return `${parsed.origin}${cleanPath}`;
    } catch (_) {
      return "";
    }
  }

  const API_BASE = resolveApiBase(URL_PARAMS.get("api"));

  // Admin auth relies solely on the HttpOnly cookie backed by PostgreSQL `admin_sessions`.
  // Actively purge any legacy browser-stored tokens from older builds.
  function purgeLegacyBrowserTokens() {
    for (const key of LEGACY_TOKEN_KEYS) {
      try { localStorage.removeItem(key); } catch (_) {}
      try { sessionStorage.removeItem(key); } catch (_) {}
    }
  }

  function broadcastSignout() {
    try { localStorage.setItem(SIGNOUT_BROADCAST_KEY, String(Date.now())); } catch (_) {}
  }

  function readSavedTab() {
    try {
      const saved = localStorage.getItem(TAB_KEY);
      if (saved) return saved;
    } catch (_) {}
    return "accounts";
  }

  function writeSavedTab(tabName) {
    try { localStorage.setItem(TAB_KEY, tabName); } catch (_) {}
  }

  const TAB_TITLES = {
    accounts: "用户管理",
    nodes: "公司节点",
    subscriptions: "订阅管理",
    devices: "登录设备",
    admins: "管理员",
    releases: "版本推送",
    audit: "审计日志"
  };

  const SUB_SOURCE_LABELS = {
    upload: "上传文件",
    paste: "粘贴 YAML",
    url: "远程 URL"
  };

  const MAX_SUBSCRIPTION_YAML_BYTES = 4 * 1024 * 1024;

  const NODE_STATUS_LABELS = {
    online: "在线",
    maintenance: "维护中",
    offline: "已停用"
  };

  const DEFAULT_NODE_MONTHLY_QUOTA_BYTES = 1_000_000_000_000;
  const MIN_NODE_MONTHLY_QUOTA_GB = 1;
  const MAX_NODE_MONTHLY_QUOTA_GB = 100_000;

  // ================================================================
  // 30 Built-in Cute Animal Avatars (A01-A30, static ./avatars/*.jpg)
  // ================================================================
  const AVATAR_CATALOG = [
    { id: "A01", name: "柴犬" },
    { id: "A02", name: "大熊猫" },
    { id: "A03", name: "橘猫" },
    { id: "A04", name: "垂耳兔" },
    { id: "A05", name: "狐狸" },
    { id: "A06", name: "小企鹅" },
    { id: "A07", name: "小棕熊" },
    { id: "A08", name: "考拉" },
    { id: "A09", name: "柯基" },
    { id: "A10", name: "水豚" },
    { id: "A11", name: "小熊猫" },
    { id: "A12", name: "海豹" },
    { id: "A13", name: "青蛙" },
    { id: "A14", name: "小黄鸭" },
    { id: "A15", name: "小猪" },
    { id: "A16", name: "小绵羊" },
    { id: "A17", name: "小奶牛" },
    { id: "A18", name: "小狮子" },
    { id: "A19", name: "小老虎" },
    { id: "A20", name: "猫头鹰" },
    { id: "A21", name: "小象" },
    { id: "A22", name: "小恐龙" },
    { id: "A23", name: "小鲸鱼" },
    { id: "A24", name: "小章鱼" },
    { id: "A25", name: "海獭" },
    { id: "A26", name: "小刺猬" },
    { id: "A27", name: "羊驼" },
    { id: "A28", name: "浣熊" },
    { id: "A29", name: "树懒" },
    { id: "A30", name: "仓鼠" }
  ];
  const AVATAR_MAP = new Map(AVATAR_CATALOG.map((item) => [item.id, item]));
  const VALID_AVATAR_ID_RE = /^A(?:0[1-9]|[12][0-9]|30)$/;

  function normalizeAvatarId(raw) {
    const id = String(raw || "").trim().toUpperCase();
    return VALID_AVATAR_ID_RE.test(id) ? id : "";
  }

  function avatarDisplayLabel(avatarId) {
    const id = normalizeAvatarId(avatarId);
    if (!id) return "默认首字母";
    const item = AVATAR_MAP.get(id);
    return item ? `${item.name} · ${item.id}` : "默认首字母";
  }

  function avatarAssetUrl(id) {
    const clean = normalizeAvatarId(id);
    if (!clean) return "";
    if (window.location.protocol === "file:") {
      return `./avatars/${clean}.jpg`;
    }
    return `/avatars/${clean}.jpg`;
  }

  function renderUserAvatar(avatarId, username, opts = {}) {
    const id = normalizeAvatarId(avatarId);
    const sizeCls = opts.size ? ` size-${opts.size}` : "";
    const extraCls = opts.extraClass ? ` ${opts.extraClass}` : "";
    const initial = (String(username || "?").trim() || "?").slice(0, 1).toUpperCase();
    if (id) {
      const item = AVATAR_MAP.get(id);
      const alt = item ? item.name : id;
      const src = avatarAssetUrl(id);
      return `<span class="user-avatar has-photo${sizeCls}${extraCls}" title="${escapeHtml(alt)}" data-fallback-initial="${escapeHtml(initial)}"><img class="avatar-img" src="${escapeHtml(src)}" alt="${escapeHtml(alt)}" loading="lazy" decoding="async" /></span>`;
    }
    return `<span class="user-avatar${sizeCls}${extraCls}">${escapeHtml(initial)}</span>`;
  }

  document.addEventListener("error", (event) => {
    const img = event.target;
    if (!(img instanceof HTMLImageElement) || !img.classList.contains("avatar-img")) {
      return;
    }
    const avatarWrap = img.closest(".user-avatar");
    if (avatarWrap) {
      const fallback = avatarWrap.dataset.fallbackInitial || "?";
      avatarWrap.classList.remove("has-photo");
      avatarWrap.textContent = fallback;
      return;
    }
    const thumbWrap = img.closest(".avatar-pick-thumb");
    if (thumbWrap) {
      const option = thumbWrap.closest("[data-pick-avatar]");
      const code = option?.dataset.pickAvatar || "?";
      thumbWrap.textContent = code;
    }
  }, true);

  // ================================================================
  // Decimal Byte Formatting (1000-based: B / KB / MB / GB / TB)
  // ================================================================
  function currentPeriodMonth(now = new Date()) {
    const shanghai = new Date(now.getTime() + 8 * 3600 * 1000);
    const y = shanghai.getUTCFullYear();
    const m = String(shanghai.getUTCMonth() + 1).padStart(2, "0");
    return `${y}-${m}`;
  }

  function formatBytes(bytes) {
    const num = Number(bytes);
    if (!Number.isFinite(num) || num < 0) return "—";
    if (num < 999.5) return `${Math.round(num)} B`;
    const units = ["KB", "MB", "GB", "TB", "PB"];
    let amount = num;
    let unit = "B";
    for (const next of units) {
      if (amount >= 1000 || (unit === "B" && amount >= 999.5)) {
        amount /= 1000;
        unit = next;
      } else {
        break;
      }
    }
    const decimals = amount >= 100 ? 1 : 2;
    let rounded = Number(amount.toFixed(decimals));
    const unitIdx = units.indexOf(unit);
    if (rounded >= 1000 && unitIdx >= 0 && unitIdx < units.length - 1) {
      rounded = Number((rounded / 1000).toFixed(2));
      unit = units[unitIdx + 1];
    }
    return `${rounded} ${unit}`;
  }

  function formatUsagePercent(pct) {
    const n = Number(pct);
    if (!Number.isFinite(n) || n <= 0) return "0%";
    return `${Number(n.toFixed(1))}%`;
  }

  function formatQuotaGBInput(bytes) {
    const num = Number(bytes);
    const validBytes = Number.isFinite(num) && num > 0 ? num : DEFAULT_NODE_MONTHLY_QUOTA_BYTES;
    return String(Number((validBytes / 1_000_000_000).toFixed(3)));
  }

  function normalizeTrafficTotals(raw, fallbackMonth) {
    const periodMonth = (raw && raw.periodMonth) || fallbackMonth || state?.stats?.periodMonth || currentPeriodMonth();
    const rxBytes = Math.max(0, Number(raw?.rxBytes) || 0);
    const txBytes = Math.max(0, Number(raw?.txBytes) || 0);
    const totalRaw = Number(raw?.totalBytes);
    const totalBytes = Number.isFinite(totalRaw) && totalRaw >= 0 ? totalRaw : rxBytes + txBytes;
    return { periodMonth, rxBytes, txBytes, totalBytes };
  }

  function buildNodeTrafficSummary(rxBytes, txBytes, monthlyQuotaBytes, periodMonth) {
    const rx = Math.max(0, Number(rxBytes) || 0);
    const tx = Math.max(0, Number(txBytes) || 0);
    const totalBytes = rx + tx;
    const quotaRaw = Number(monthlyQuotaBytes);
    const quota = Number.isFinite(quotaRaw) && quotaRaw > 0 ? quotaRaw : DEFAULT_NODE_MONTHLY_QUOTA_BYTES;
    const usagePercent = quota > 0 ? Math.round((totalBytes / quota) * 1000) / 10 : 0;
    const warningLevel = usagePercent >= 100 ? "exceeded" : usagePercent >= 80 ? "warning" : "normal";
    return {
      periodMonth: periodMonth || currentPeriodMonth(),
      rxBytes: rx,
      txBytes: tx,
      totalBytes,
      monthlyQuotaBytes: quota,
      usagePercent,
      warningLevel
    };
  }

  function getNodeTrafficSummary(node) {
    const raw = node?.monthlyTraffic;
    const quotaRaw = Number(raw?.monthlyQuotaBytes ?? node?.monthlyQuotaBytes);
    const monthlyQuotaBytes = Number.isFinite(quotaRaw) && quotaRaw > 0 ? quotaRaw : DEFAULT_NODE_MONTHLY_QUOTA_BYTES;
    const periodMonth = raw?.periodMonth || state?.stats?.periodMonth || currentPeriodMonth();
    const rxBytes = Math.max(0, Number(raw?.rxBytes) || 0);
    const txBytes = Math.max(0, Number(raw?.txBytes) || 0);
    const totalRaw = Number(raw?.totalBytes);
    const totalBytes = Number.isFinite(totalRaw) && totalRaw >= 0 ? totalRaw : rxBytes + txBytes;
    const usagePercent = typeof raw?.usagePercent === "number" && Number.isFinite(raw.usagePercent)
      ? raw.usagePercent
      : (monthlyQuotaBytes > 0 ? Math.round((totalBytes / monthlyQuotaBytes) * 1000) / 10 : 0);
    const rawLevel = raw?.warningLevel;
    const warningLevel = (rawLevel === "normal" || rawLevel === "warning" || rawLevel === "exceeded")
      ? rawLevel
      : (usagePercent >= 100 ? "exceeded" : usagePercent >= 80 ? "warning" : "normal");
    return {
      periodMonth,
      rxBytes,
      txBytes,
      totalBytes,
      monthlyQuotaBytes,
      usagePercent,
      warningLevel
    };
  }

  // ================================================================
  // Unified 4-Region Flag SVGs (JP / SG / US / HK + clean fallback)
  // ================================================================
  function flagIcon(regionCode) {
    const code = String(regionCode || "").trim().toUpperCase();
    const svgs = {
      JP: '<svg viewBox="0 0 18 12"><rect width="18" height="12" fill="#FFFFFF"/><circle cx="9" cy="6" r="3.4" fill="#BC002D"/></svg>',
      SG: '<svg viewBox="0 0 18 12"><rect width="18" height="6" fill="#EF3340"/><rect y="6" width="18" height="6" fill="#FFFFFF"/><circle cx="4.5" cy="3" r="1.9" fill="#FFFFFF"/><circle cx="5.2" cy="3" r="1.5" fill="#EF3340"/></svg>',
      US: '<svg viewBox="0 0 18 12"><rect width="18" height="12" fill="#FFFFFF"/><rect y="0" width="18" height="1.7" fill="#B22234"/><rect y="3.4" width="18" height="1.7" fill="#B22234"/><rect y="6.8" width="18" height="1.7" fill="#B22234"/><rect y="10.2" width="18" height="1.8" fill="#B22234"/><rect width="8" height="6.8" fill="#3C3B6E"/></svg>',
      HK: '<svg viewBox="0 0 18 12"><rect width="18" height="12" fill="#DE2910"/><circle cx="9" cy="6" r="2.6" fill="none" stroke="#FFFFFF" stroke-width="1.2"/><circle cx="9" cy="6" r="0.9" fill="#FFFFFF"/></svg>'
    };
    if (svgs[code]) {
      return `<span class="flag-svg" aria-hidden="true">${svgs[code]}</span>`;
    }
    const label = escapeHtml((code || "GL").slice(0, 2));
    return `<span class="flag-svg" aria-hidden="true"><span class="flag-fallback">${label}</span></span>`;
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function cssEscape(value) {
    const str = String(value ?? "");
    if (typeof CSS !== "undefined" && typeof CSS.escape === "function") {
      return CSS.escape(str);
    }
    return str.replace(/[\0-\x1f\x7f"\\]/g, (c) => `\\${c.codePointAt(0).toString(16)} `);
  }

  function sanitizeDownloadHref(raw) {
    const url = String(raw || "").trim();
    if (/^https?:\/\//i.test(url) || (url.startsWith("/") && !url.startsWith("//") && !url.startsWith("/\\"))) {
      return url;
    }
    return "";
  }

  // ================================================================
  // Latency Badge (<=1000 green, 1001-2000 orange, >2000 black, timeout red)
  // ================================================================
  function getLatencyBadge(node, options = {}) {
    const preferLatency = Boolean(options.preferLatency);
    if (!preferLatency && node.status === "maintenance") {
      return { text: "维护中", cls: "orange", colorVar: "var(--lg-warn)" };
    }
    if (!preferLatency && node.status === "offline") {
      return { text: "已停用", cls: "muted", colorVar: "var(--lg-muted)" };
    }
    if (node.latencyMs == null) {
      return { text: preferLatency ? "未测试" : "暂无数据", cls: "muted", colorVar: "var(--lg-muted)" };
    }
    if (node.latencyMs < 0) {
      return { text: "超时", cls: "red", colorVar: "var(--lg-destructive)" };
    }
    const ms = Math.round(Number(node.latencyMs));
    if (ms <= 1000) {
      return { text: `${ms} ms`, cls: "green", colorVar: "var(--lg-on-ink)" };
    }
    if (ms <= 2000) {
      return { text: `${ms} ms`, cls: "orange", colorVar: "var(--lg-warn)" };
    }
    return { text: `${ms} ms`, cls: "black", colorVar: "var(--lg-high)" };
  }

  function formatRelativeTime(iso) {
    if (!iso) return "未知";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    const diffSec = Math.floor((Date.now() - d.getTime()) / 1000);
    if (diffSec < 60) return "刚刚活跃";
    if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`;
    if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} 小时前`;
    if (diffSec < 86400 * 7) return `${Math.floor(diffSec / 86400)} 天前`;
    return formatLocalDateTime(iso);
  }

  function formatLocalDateTime(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  // ================================================================
  // Demo Dataset (aligned with /api/v1/* JSON contract)
  // ================================================================
  function createDemoState() {
    const now = Date.now();
    const ago = (mins) => new Date(now - mins * 60 * 1000).toISOString();
    const periodMonth = currentPeriodMonth();
    return {
      currentUser: {
        id: "00000000-0000-4000-8000-000000000001",
        username: "winjay",
        email: "winjay@ygvpn.example",
        role: "超级管理员",
        isAdmin: true,
        accountType: "admin",
        status: "active",
        lastLoginAt: ago(2)
      },
      admins: [
        {
          id: "00000000-0000-4000-8000-000000000001",
          username: "winjay",
          email: "winjay@ygvpn.example",
          role: "超级管理员",
          status: "active",
          lastLoginAt: ago(2),
          createdAt: ago(14400),
          updatedAt: ago(2)
        },
        {
          id: "00000000-0000-4000-8000-000000000010",
          username: "ops-admin",
          email: "ops@ygvpn.example",
          role: "运维管理员",
          status: "active",
          lastLoginAt: ago(380),
          createdAt: ago(7200),
          updatedAt: ago(380)
        }
      ],
      nodes: [
        {
          id: "jp-tyo-3",
          name: "日本 1",
          regionCode: "JP",
          serverLabel: "东京",
          exitIP: "172.237.6.124",
          status: "online",
          latencyMs: 192,
          protocols: ["Hy2 v6", "Reality v6", "Reality v4", "WG"],
          hasWireGuard: true,
          hasExtraProxies: true,
          protocolType: "wireguard",
          endpointHost: "2600:3c18::2000:c6ff:fe03:d12c",
          endpointPort: 51820,
          relay: null,
          sortOrder: 10,
          assignedCount: 4,
          monthlyQuotaBytes: DEFAULT_NODE_MONTHLY_QUOTA_BYTES,
          monthlyTraffic: buildNodeTrafficSummary(248_600_000_000, 36_400_000_000, DEFAULT_NODE_MONTHLY_QUOTA_BYTES, periodMonth)
        },
        {
          id: "sg-sin-1",
          name: "新加坡 2",
          regionCode: "SG",
          serverLabel: "新加坡",
          exitIP: "139.162.41.88",
          status: "online",
          latencyMs: 248,
          protocols: ["Hy2 v6", "Reality v4", "WG"],
          hasWireGuard: true,
          hasExtraProxies: true,
          protocolType: "wireguard",
          endpointHost: "139.162.41.88",
          endpointPort: 51820,
          relay: null,
          sortOrder: 20,
          assignedCount: 2,
          monthlyQuotaBytes: DEFAULT_NODE_MONTHLY_QUOTA_BYTES,
          monthlyTraffic: buildNodeTrafficSummary(742_000_000_000, 108_000_000_000, DEFAULT_NODE_MONTHLY_QUOTA_BYTES, periodMonth)
        },
        {
          id: "us-lax-1",
          name: "美国 3",
          regionCode: "US",
          serverLabel: "洛杉矶",
          exitIP: "45.79.112.19",
          status: "online",
          latencyMs: 1180,
          protocols: ["Reality v4", "WG"],
          hasWireGuard: true,
          hasExtraProxies: true,
          protocolType: "wireguard",
          endpointHost: "45.79.112.19",
          endpointPort: 51820,
          relay: null,
          sortOrder: 30,
          assignedCount: 2,
          monthlyQuotaBytes: DEFAULT_NODE_MONTHLY_QUOTA_BYTES,
          monthlyTraffic: buildNodeTrafficSummary(912_000_000_000, 140_000_000_000, DEFAULT_NODE_MONTHLY_QUOTA_BYTES, periodMonth)
        },
        {
          id: "hk-hkg-1",
          name: "香港 4",
          regionCode: "HK",
          serverLabel: "香港",
          exitIP: "103.85.22.14",
          status: "maintenance",
          latencyMs: null,
          protocols: ["Reality v4"],
          hasWireGuard: false,
          hasExtraProxies: true,
          protocolType: "vless-reality",
          endpointHost: "103.85.22.14",
          endpointPort: 443,
          relay: null,
          sortOrder: 40,
          assignedCount: 1,
          monthlyQuotaBytes: DEFAULT_NODE_MONTHLY_QUOTA_BYTES,
          monthlyTraffic: buildNodeTrafficSummary(14_200_000_000, 2_300_000_000, DEFAULT_NODE_MONTHLY_QUOTA_BYTES, periodMonth)
        }
      ],
      accounts: [
        {
          id: "00000000-0000-4000-8000-000000000002",
          username: "alice",
          email: "alice@ygvpn.example",
          role: "家人",
          avatarId: "A03",
          isAdmin: false,
          accountType: "user",
          status: "active",
          maxDevices: 3,
          expiresAt: null,
          syncVersion: 9,
          nodeIds: ["jp-tyo-3", "sg-sin-1"],
          defaultNodeId: "jp-tyo-3",
          subscriptionIds: ["sub_demo_corp", "sub_demo_ai"],
          monthlyTraffic: {
            periodMonth,
            rxBytes: 430_400_000_000,
            txBytes: 60_200_000_000,
            totalBytes: 490_600_000_000
          },
          nodeTraffic: [
            { nodeId: "sg-sin-1", rxBytes: 312_000_000_000, txBytes: 44_000_000_000, totalBytes: 356_000_000_000 },
            { nodeId: "jp-tyo-3", rxBytes: 118_400_000_000, txBytes: 16_200_000_000, totalBytes: 134_600_000_000 }
          ],
          devices: [
            {
              id: "10000000-0000-4000-8000-000000000003",
              deviceName: "Alice MacBook Air",
              osVersion: "macOS 15.4",
              tunnelIP: "10.66.66.4",
              lastSeenAt: ago(14),
              isCurrent: false,
              monthlyTraffic: {
                periodMonth,
                rxBytes: 430_400_000_000,
                txBytes: 60_200_000_000,
                totalBytes: 490_600_000_000
              }
            }
          ]
        },
        {
          id: "00000000-0000-4000-8000-000000000003",
          username: "studio-dev",
          email: "dev@ygvpn.example",
          role: "研发机",
          avatarId: "A01",
          isAdmin: false,
          accountType: "user",
          status: "active",
          maxDevices: 2,
          expiresAt: null,
          syncVersion: 6,
          nodeIds: ["jp-tyo-3", "us-lax-1"],
          defaultNodeId: "jp-tyo-3",
          subscriptionIds: ["sub_demo_corp"],
          monthlyTraffic: {
            periodMonth,
            rxBytes: 1_024_000_000_000,
            txBytes: 157_500_000_000,
            totalBytes: 1_181_500_000_000
          },
          nodeTraffic: [
            { nodeId: "us-lax-1", rxBytes: 912_000_000_000, txBytes: 140_000_000_000, totalBytes: 1_052_000_000_000 },
            { nodeId: "jp-tyo-3", rxBytes: 112_000_000_000, txBytes: 17_500_000_000, totalBytes: 129_500_000_000 }
          ],
          devices: [
            {
              id: "10000000-0000-4000-8000-000000000004",
              deviceName: "Build Mini M4",
              osVersion: "macOS 15.5",
              tunnelIP: "10.66.66.5",
              lastSeenAt: ago(960),
              isCurrent: false,
              monthlyTraffic: {
                periodMonth,
                rxBytes: 1_024_000_000_000,
                txBytes: 157_500_000_000,
                totalBytes: 1_181_500_000_000
              }
            }
          ]
        },
        {
          id: "00000000-0000-4000-8000-000000000004",
          username: "guest-tmp",
          email: "guest@ygvpn.example",
          role: "访客",
          avatarId: "A10",
          isAdmin: false,
          accountType: "user",
          status: "active",
          maxDevices: 1,
          expiresAt: null,
          syncVersion: 3,
          nodeIds: ["jp-tyo-3"],
          defaultNodeId: "jp-tyo-3",
          subscriptionIds: [],
          monthlyTraffic: {
            periodMonth,
            rxBytes: 18_200_000_000,
            txBytes: 2_700_000_000,
            totalBytes: 20_900_000_000
          },
          nodeTraffic: [
            { nodeId: "jp-tyo-3", rxBytes: 18_200_000_000, txBytes: 2_700_000_000, totalBytes: 20_900_000_000 }
          ],
          devices: [
            {
              id: "10000000-0000-4000-8000-000000000005",
              deviceName: "Guest Air",
              osVersion: "macOS 15.2",
              tunnelIP: "10.66.66.6",
              lastSeenAt: ago(4320),
              isCurrent: false,
              monthlyTraffic: {
                periodMonth,
                rxBytes: 18_200_000_000,
                txBytes: 2_700_000_000,
                totalBytes: 20_900_000_000
              }
            }
          ]
        }
      ],
      subscriptions: [
        {
          id: "sub_demo_corp",
          name: "公司全员专线订阅",
          sourceType: "url",
          sourceUrl: "https://sub.example.com/api/v1/client/subscribe?token=demo-corp",
          rawYaml: "proxies:\n  - name: JP-Edge-01\n    type: vless\n    server: 198.51.100.10\n    port: 443\n  - name: SG-Edge-02\n    type: hysteria2\n    server: 198.51.100.11\n    port: 443\nproxy-groups:\n  - name: Proxies\n    type: select\n    proxies: [JP-Edge-01, SG-Edge-02]\n  - name: AI\n    type: select\n    proxies: [JP-Edge-01]\nrules:\n  - DOMAIN-SUFFIX,openai.com,AI\n  - MATCH,Proxies\n",
          proxyCount: 24,
          groupCount: 6,
          ruleCount: 312,
          uploadBytes: 38_400_000_000,
          downloadBytes: 241_600_000_000,
          totalBytes: 1_000_000_000_000,
          expireAt: new Date(now + 45 * 86400 * 1000).toISOString(),
          status: "active",
          isDefault: true,
          lastFetchedAt: ago(25),
          contentHash: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
          assignedUserIds: ["00000000-0000-4000-8000-000000000002", "00000000-0000-4000-8000-000000000003"],
          assignedCount: 2,
          createdAt: ago(4320),
          updatedAt: ago(25)
        },
        {
          id: "sub_demo_ai",
          name: "AI 研发专用分流",
          sourceType: "upload",
          sourceUrl: null,
          rawYaml: "proxies:\n  - name: US-AI-01\n    type: vless\n    server: 203.0.113.20\n    port: 443\nproxy-groups:\n  - name: AI\n    type: select\n    proxies: [US-AI-01]\nrules:\n  - DOMAIN-SUFFIX,anthropic.com,AI\n  - MATCH,DIRECT\n",
          proxyCount: 8,
          groupCount: 3,
          ruleCount: 96,
          uploadBytes: 0,
          downloadBytes: 0,
          totalBytes: 0,
          expireAt: null,
          status: "active",
          isDefault: false,
          lastFetchedAt: null,
          contentHash: "9f8e7d6c5b4a3210fedcba9876543210",
          assignedUserIds: ["00000000-0000-4000-8000-000000000002"],
          assignedCount: 1,
          createdAt: ago(1440),
          updatedAt: ago(180)
        }
      ],
      settings: {
        defaultMaxDevices: 3,
        minMaxDevices: 1,
        maxMaxDevices: 50,
        updatedBy: "winjay",
        updatedAt: ago(1520)
      },
      auditLogs: [
        { id: 107, actorType: "user", actorName: "alice", action: "client.profile_updated", targetType: "user", targetId: "alice", detail: { username: "alice", avatarId: "A03", changedFields: ["avatarId"] }, createdAt: ago(6) },
        { id: 106, actorType: "user", actorName: "studio-dev", action: "client.password_changed", targetType: "user", targetId: "studio-dev", detail: { username: "studio-dev", revokedOtherDevices: 1 }, createdAt: ago(9) },
        { id: 105, actorType: "admin", actorName: "winjay", action: "admin.account_node_granted", targetType: "user", targetId: "alice", detail: { nodeId: "sg-sin-1" }, createdAt: ago(12) },
        { id: 104, actorType: "admin", actorName: "winjay", action: "admin.node_updated", targetType: "node", targetId: "hk-hkg-1", detail: { name: "香港 4", status: "maintenance", changedFields: ["status"] }, createdAt: ago(48) },
        { id: 103, actorType: "user", actorName: "alice", action: "auth.login", targetType: "device", targetId: "Alice MacBook Air", detail: { clientType: "macos", deviceName: "Alice MacBook Air", tunnelIP: "10.66.66.4" }, createdAt: ago(120) },
        { id: 102, actorType: "admin", actorName: "winjay", action: "admin.account_created", targetType: "user", targetId: "guest-tmp", detail: { username: "guest-tmp", maxDevices: 1, nodeIds: ["jp-tyo-3"] }, createdAt: ago(1440) },
        { id: 101, actorType: "admin", actorName: "winjay", action: "auth.admin_login", targetType: "admin", targetId: "winjay", detail: { clientType: "web-admin" }, createdAt: ago(1520) }
      ]
    };
  }

  // ================================================================
  // Application State
  // ================================================================
  const state = {
    mode: FORCE_DEMO ? "demo" : "live",
    currentUser: null,
    admins: [],
    nodes: [],
    subscriptions: [],
    accounts: [],
    settings: {
      defaultMaxDevices: 3,
      minMaxDevices: 1,
      maxMaxDevices: 50,
      updatedBy: "",
      updatedAt: null
    },
    devicePolicyDirty: false,
    stats: null,
    auditLogs: [],
    releases: [],
    releasePlatform: "macos",
    adminSessions: [],
    cacheStats: null,
    activeTab: TAB_TITLES[readSavedTab()] ? readSavedTab() : "accounts",
    filterNodeId: null,
    searchQuery: "",
    nodeSearchQuery: "",
    subSearchQuery: "",
    deviceSearchQuery: "",
    adminSearchQuery: "",
    auditFilter: "all",
    lastSyncedAt: null,
    busyKeys: new Set(),
    nodeProbeMeta: new Map(),
    nodeDetailAutoProbedIds: new Set(),
    subNodesCache: new Map(),
    subProbeResults: new Map(),
    subNodesDialogFilter: "all",
    subNodesDialogSort: "default",
    subNodesDialogSearch: "",
    subNodesProbeRunId: 0,
    pendingConfirm: null
  };

  let demoStore = createDemoState();
  let toastTimer = null;
  let bootstrapReqSeq = 0;
  let auditReqSeq = 0;
  let adminOpsReqSeq = 0;
  let releaseListRequest = 0;
  let deployScriptReqSeq = 0;
  let enrollIssueSeq = 0;
  let devicePolicySaveSeq = 0;
  let devicePolicySaving = false;
  let intendedOpenMenuId = null;
  let intendedOpenMenuTab = null;
  const dirtyTabs = new Set();
  const TAB_LOAD_TTL_MS = 15_000;
  const tabLoadState = new Map();

  function debounce(fn, ms) {
    let timer = null;
    return (...args) => {
      clearTimeout(timer);
      timer = setTimeout(() => fn(...args), ms);
    };
  }

  // ================================================================
  // Toast & Screen Reader Announcements
  // ================================================================
  const toastEl = document.getElementById("lg-toast");
  const toastText = document.getElementById("lg-toast-text");
  const srLive = document.getElementById("sr-live");
  const toastHomeParent = toastEl?.parentElement || document.body;
  let toastActive = false;
  let toastReparenting = false;
  const openDialogStack = [];

  function getTopOpenDialog() {
    for (let i = openDialogStack.length - 1; i >= 0; i -= 1) {
      const dlg = openDialogStack[i];
      if (dlg?.open && !dlg.hasAttribute("data-closing")) return dlg;
      openDialogStack.splice(i, 1);
    }
    const openDialogs = document.querySelectorAll("dialog[open]:not([data-closing])");
    return openDialogs.length ? openDialogs[openDialogs.length - 1] : null;
  }

  function restoreToastHost(keepOpen = false, forceTopLayer = false, preferredHost = null) {
    if (!toastEl) return;
    const isOpen = Boolean(toastEl.matches?.(":popover-open"));
    const shouldKeep = Boolean(keepOpen && (toastActive || isOpen));
    const validPreferred = preferredHost?.open && !preferredHost.hasAttribute("data-closing") ? preferredHost : null;
    const targetHost = shouldKeep ? (validPreferred || getTopOpenDialog() || toastHomeParent) : toastHomeParent;
    const needsMove = toastEl.parentElement !== targetHost;
    const needsPromote = Boolean(shouldKeep && (needsMove || forceTopLayer || !isOpen));
    if (!needsMove && !needsPromote) return;
    toastReparenting = true;
    try {
      if (isOpen && typeof toastEl.hidePopover === "function") {
        try { toastEl.hidePopover(); } catch (_) {}
      }
      if (needsMove) {
        targetHost.appendChild(toastEl);
      }
      if (shouldKeep && typeof toastEl.showPopover === "function") {
        try { toastEl.showPopover(); } catch (_) {}
      }
    } finally {
      queueMicrotask(() => { toastReparenting = false; });
    }
  }

  toastEl?.querySelector('[popovertargetaction="hide"]')?.addEventListener("click", () => {
    toastActive = false;
  });

  toastEl?.addEventListener("toggle", (e) => {
    if (
      e.newState === "closed"
      && !toastReparenting
      && !toastEl.matches?.(":popover-open")
      && !toastEl.closest("dialog:not([open])")
    ) {
      toastActive = false;
      restoreToastHost(false);
    }
  });

  function notify(msg) {
    if (!msg) return;
    toastText.textContent = msg;
    toastActive = true;
    restoreToastHost(true, true);
    if (typeof document.ariaNotify === "function") {
      document.ariaNotify(msg);
    } else {
      srLive.textContent = "";
      requestAnimationFrame(() => { srLive.textContent = msg; });
    }
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      if (!toastEl.matches(":focus-within") && typeof toastEl.hidePopover === "function") {
        toastActive = false;
        try { toastEl.hidePopover(); } catch (_) {}
        restoreToastHost(false);
      }
    }, 3000);
  }

  const nativeDialogShowModal = typeof HTMLDialogElement !== "undefined" ? HTMLDialogElement.prototype.showModal : null;
  if (typeof nativeDialogShowModal === "function") {
    document.querySelectorAll("dialog").forEach((dlg) => {
      dlg.showModal = function showModalWithToastHost() {
        nativeDialogShowModal.call(this);
        const idx = openDialogStack.indexOf(this);
        if (idx >= 0) openDialogStack.splice(idx, 1);
        openDialogStack.push(this);
        if (toastActive) {
          restoreToastHost(true, true, this);
        }
      };
    });
  }

  // ================================================================
  // Glisse Loading Effects (Top Progress Bar + Button Spinner + Skeleton)
  // ================================================================
  const topbarProgressEl = document.getElementById("lg-topbar-progress");
  let activeRequestCount = 0;

  function beginTopbarProgress() {
    activeRequestCount += 1;
    topbarProgressEl?.classList.add("active");
  }

  function endTopbarProgress() {
    activeRequestCount = Math.max(0, activeRequestCount - 1);
    if (activeRequestCount === 0) {
      topbarProgressEl?.classList.remove("active");
    }
  }

  function setButtonLoading(btn, loading, loadingLabel) {
    if (!btn) return;
    if (loading) {
      if (btn.dataset.loading === "true") return;
      btn.dataset.origHtml = btn.innerHTML;
      btn.dataset.loading = "true";
      btn.disabled = true;
      const isIconOnly = btn.dataset.size === "icon" || btn.dataset.icon === "only";
      btn.innerHTML = isIconOnly
        ? '<span class="lg-spinner lg-spinner-sm" aria-hidden="true"></span>'
        : `<span class="lg-spinner" aria-hidden="true"></span><span>${escapeHtml(loadingLabel || btn.textContent.trim() || "处理中…")}</span>`;
    } else {
      if (btn.dataset.origHtml !== undefined) {
        btn.innerHTML = btn.dataset.origHtml;
        delete btn.dataset.origHtml;
      }
      delete btn.dataset.loading;
      btn.disabled = false;
    }
  }

  function skeletonHTML(rows = 2) {
    const widths = ["62%", "48%", "74%"];
    return `<div class="lg-skeleton-wrap">${Array.from({ length: rows }, (_, i) =>
      `<div class="lg-skeleton-line" style="width:${widths[i % widths.length]};"></div>`
    ).join("")}</div>`;
  }

  // ================================================================
  // API Client (/api/v1/*)
  // ================================================================
  class ApiError extends Error {
    constructor(message, status, code, data) {
      super(message);
      this.status = status;
      this.code = code || "unknown";
      this.data = data;
    }
  }

  async function apiRequest(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (options.body !== undefined && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }

    const showBar = !options.silentProgress;
    if (showBar) beginTopbarProgress();
    let res;
    try {
      res = await fetch(`${API_BASE}${path}`, {
        method: options.method || "GET",
        headers,
        credentials: "same-origin",
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined
      });
    } catch (err) {
      throw new ApiError("无法连接到控制面服务", 0, "network_error", err);
    } finally {
      if (showBar) endTopbarProgress();
    }

    const contentType = res.headers.get("content-type") || "";
    let payload = null;
    if (contentType.includes("application/json")) {
      try { payload = await res.json(); } catch (_) { payload = null; }
    }

    if (!res.ok) {
      if (res.status === 401 && !options.skipAuth && !options.silentAuth) {
        clearSessionAndReturnToLogin(payload?.error?.message || "登录会话已失效，请重新登录");
      }
      const errCode = payload?.error?.code || (res.status === 404 || res.status === 405 || res.status === 501 ? "api_unavailable" : "http_error");
      const errMsg = payload?.error?.message || (errCode === "api_unavailable" ? "当前环境未挂载控制面 API" : `请求失败（HTTP ${res.status}）`);
      throw new ApiError(errMsg, res.status, errCode, payload);
    }

    if (!payload && res.status !== 204) {
      throw new ApiError("当前环境未返回控制面 JSON 响应", res.status, "api_unavailable", null);
    }

    return payload;
  }

  function resetSessionUI({ broadcast = false, reason = "" } = {}) {
    state.currentUser = null;
    state.admins = [];
    state.nodes = [];
    state.subscriptions = [];
    state.accounts = [];
    state.stats = null;
    state.auditLogs = [];
    state.releases = [];
    state.adminSessions = [];
    state.cacheStats = null;
    state.lastSyncedAt = null;
    state.devicePolicyDirty = false;
    state.pendingConfirm = null;
    state.busyKeys.clear();
    state.nodeProbeMeta.clear();
    state.nodeDetailAutoProbedIds.clear();
    state.subNodesCache.clear();
    state.subProbeResults.clear();
    state.subNodesProbeRunId += 1;

    bootstrapReqSeq += 1;
    auditReqSeq += 1;
    adminOpsReqSeq += 1;
    releaseListRequest += 1;
    accountDialogGuard.bump();
    adminDialogGuard.bump();
    nodeDialogGuard.bump();
    deployScriptReqSeq += 1;
    enrollIssueSeq += 1;
    devicePolicySaveSeq += 1;
    devicePolicySaving = false;
    tabLoadState.clear();
    setButtonLoading(document.getElementById("btn-save-device-policy"), false);

    toastActive = false;
    clearTimeout(toastTimer);
    if (typeof toastEl?.hidePopover === "function") {
      try { toastEl.hidePopover(); } catch (_) {}
    }
    restoreToastHost(false);

    document.querySelectorAll("dialog[open]").forEach((dlg) => {
      dlg.removeAttribute("data-closing");
      dlg.close();
    });
    const secretValEl = document.getElementById("secret-dialog-value");
    if (secretValEl) secretValEl.textContent = "";
    const deployOutEl = document.getElementById("deploy-script-output");
    if (deployOutEl) deployOutEl.value = "";
    if (!FORCE_DEMO && !STANDALONE_DEMO_FALLBACK) {
      const loginPwEl = document.getElementById("login-password");
      if (loginPwEl) loginPwEl.value = "";
    }

    purgeLegacyBrowserTokens();
    if (broadcast) broadcastSignout();
    delete document.documentElement.dataset.booting;
    renderAll();
    showScreen("login");
    const errEl = document.getElementById("login-error");
    if (errEl) errEl.textContent = reason || "";
  }

  function clearSessionAndReturnToLogin(reason, opts = {}) {
    resetSessionUI({ broadcast: opts.broadcast !== false, reason });
  }

  function pushDemoAudit(action, targetType, targetId, detail) {
    demoStore.auditLogs.unshift({
      id: (demoStore.auditLogs[0]?.id || 100) + 1,
      actorType: "admin",
      actorName: state.currentUser?.username || "winjay",
      action,
      targetType,
      targetId,
      detail: detail || {},
      createdAt: new Date().toISOString()
    });
    if (demoStore.auditLogs.length > 50) {
      demoStore.auditLogs.length = 50;
    }
    state.auditLogs = [...demoStore.auditLogs];
  }

  function syncDemoAssignedCounts() {
    for (const node of demoStore.nodes) {
      node.assignedCount = demoStore.accounts.filter((a) => (a.nodeIds || []).includes(node.id)).length;
    }
    for (const sub of (demoStore.subscriptions || [])) {
      const uids = demoStore.accounts
        .filter((a) => (a.subscriptionIds || []).includes(sub.id))
        .map((a) => a.id);
      sub.assignedUserIds = uids;
      sub.assignedCount = uids.length;
    }
  }

  function computeDemoStats() {
    const periodMonth = currentPeriodMonth();
    let totalMonthlyTrafficBytes = 0;
    let totalMonthlyQuotaBytes = 0;
    let quotaWarningNodes = 0;
    let quotaExceededNodes = 0;
    for (const node of demoStore.nodes) {
      const summary = getNodeTrafficSummary(node);
      totalMonthlyTrafficBytes += summary.totalBytes;
      totalMonthlyQuotaBytes += summary.monthlyQuotaBytes;
      if (summary.warningLevel === "exceeded") quotaExceededNodes += 1;
      else if (summary.warningLevel === "warning") quotaWarningNodes += 1;
    }
    return {
      periodMonth,
      totalMonthlyTrafficBytes,
      totalMonthlyQuotaBytes,
      quotaWarningNodes,
      quotaExceededNodes
    };
  }

  async function loadBootstrap(silent = false, extraOptions = {}) {
    const reqSeq = ++bootstrapReqSeq;
    if (state.mode === "demo") {
      syncDemoAssignedCounts();
      state.currentUser = demoStore.currentUser;
      state.admins = demoStore.admins;
      state.nodes = demoStore.nodes;
      state.subscriptions = demoStore.subscriptions || [];
      state.accounts = demoStore.accounts;
      state.settings = normalizeSystemSettings(demoStore.settings);
      state.stats = computeDemoStats();
      state.auditLogs = demoStore.auditLogs;
      demoStore.releases ??= [
        {
          id: "rel_demo_103",
          platform: "macos",
          version: "1.0.3",
          build: 3,
          downloadUrl: "https://github.com/winjayzwj/YG-VPN/releases/download/v1.0.3/YG-VPN-macOS-arm64.dmg",
          sha256: "4c68b8c300000000000000000000000000000000000000000000000000000000",
          releaseNotes: "- 新增公司分配与导入分组展示\n- 支持应用内下载并重启安装",
          forceUpdate: false,
          isActive: true,
          publishedBy: "winjay",
          publishedAt: new Date(Date.now() - 3600_000).toISOString(),
          updatedAt: new Date(Date.now() - 3600_000).toISOString()
        }
      ];
      state.releases = demoReleases();
      state.lastSyncedAt = new Date();
      renderAll();
      if (!silent) notify("已刷新本地演示数据");
      return true;
    }

    const bootstrapPath = extraOptions.probe
      ? "/api/v1/admin/bootstrap?probe=1"
      : extraOptions.forceRefresh
        ? "/api/v1/admin/bootstrap?refresh=1"
        : "/api/v1/admin/bootstrap";
    const data = await apiRequest(bootstrapPath, extraOptions);
    if (reqSeq !== bootstrapReqSeq) return null;
    if (extraOptions.probe && data.authenticated === false) {
      return false;
    }
    state.currentUser = data.currentUser;
    state.admins = Array.isArray(data.admins) ? data.admins : [];
    state.nodes = Array.isArray(data.nodes) ? data.nodes : [];
    state.subscriptions = Array.isArray(data.subscriptions) ? data.subscriptions : [];
    state.accounts = Array.isArray(data.accounts) ? data.accounts : [];
    state.settings = normalizeSystemSettings(data.settings);
    state.stats = data.stats && typeof data.stats === "object" ? data.stats : null;
    state.lastSyncedAt = new Date();
    renderAll();
    if (!silent) notify("已同步最新节点与账号状态");
    return true;
  }

  async function loadAuditLogs(silent = true) {
    const reqSeq = ++auditReqSeq;
    if (state.mode === "demo") {
      state.auditLogs = demoStore.auditLogs;
      renderAudit();
      if (!silent) notify("已刷新审计日志");
      return true;
    }

    const refreshBtn = document.getElementById("btn-refresh-audit");
    const listEl = document.getElementById("audit-list");
    if (!state.auditLogs.length && listEl) {
      listEl.innerHTML = skeletonHTML(3);
    }
    if (!silent) setButtonLoading(refreshBtn, true, "刷新中…");
    try {
      const data = await apiRequest("/api/v1/admin/audit?limit=50");
      if (reqSeq !== auditReqSeq) return;
      state.auditLogs = Array.isArray(data.logs) ? data.logs : [];
      renderAudit();
      if (!silent) notify("已刷新审计日志");
      return true;
    } catch (err) {
      if (reqSeq !== auditReqSeq) return;
      if (err.status !== 401) {
        notify(err.message || "加载审计日志失败");
      }
    } finally {
      if (reqSeq === auditReqSeq) {
        setButtonLoading(refreshBtn, false);
      }
    }
  }

  // ================================================================
  // Glisse Menu Manager (Smart Viewport Clamping + Light Dismiss)
  // ================================================================
  function closeAllMenus() {
    intendedOpenMenuId = null;
    intendedOpenMenuTab = null;
    document.querySelectorAll(".lg-menu-card.open").forEach((m) => {
      m.classList.remove("open");
      if (!m.dataset.staticDropUp) {
        m.classList.remove("drop-up");
      }
    });
    document.querySelectorAll("[data-menu-trigger]").forEach((t) => t.setAttribute("aria-expanded", "false"));
  }

  function positionMenuCard(menu, triggerBtn) {
    if (!menu || !triggerBtn) return;
    if (menu.id === "profile-menu") {
      menu.dataset.staticDropUp = "1";
      menu.classList.add("drop-up");
      return;
    }
    const trigRect = triggerBtn.getBoundingClientRect();
    const spaceBelow = window.innerHeight - trigRect.bottom;
    if (spaceBelow < 240 && trigRect.top > 240) {
      menu.classList.add("drop-up");
    } else {
      menu.classList.remove("drop-up");
    }
    // Keep menu inside viewport horizontally on narrow screens
    requestAnimationFrame(() => {
      const rect = menu.getBoundingClientRect();
      if (rect.right > window.innerWidth - 12) {
        menu.style.left = "auto";
        menu.style.right = "0";
      }
      if (rect.left < 12) {
        menu.style.right = "auto";
        menu.style.left = "0";
      }
    });
  }

  function toggleMenu(menuId, triggerBtn) {
    const menu = document.getElementById(menuId);
    if (!menu) return;
    const willOpen = !menu.classList.contains("open");
    closeAllMenus();
    if (willOpen) {
      intendedOpenMenuId = menuId;
      intendedOpenMenuTab = state.activeTab;
      fillLazyMenu(menu);
      menu.style.left = "";
      menu.style.right = "";
      menu.classList.add("open");
      triggerBtn?.setAttribute("aria-expanded", "true");
      positionMenuCard(menu, triggerBtn);
    }
  }

  document.addEventListener("click", (e) => {
    const trigger = e.target.closest("[data-menu-trigger]");
    if (trigger) {
      e.stopPropagation();
      toggleMenu(trigger.dataset.menuTrigger, trigger);
      return;
    }
    if (!e.target.closest(".lg-menu-card")) {
      closeAllMenus();
    }
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeAllMenus();
      closeDrawer();
    }
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "n") {
      const consoleActive = document.getElementById("screen-console").classList.contains("active");
      if (consoleActive && !document.querySelector("dialog[open]")) {
        e.preventDefault();
        if (state.activeTab === "admins") {
          openAdminDialog(null);
        } else if (state.activeTab === "nodes") {
          openNodeDialog(null);
        } else if (state.activeTab === "subscriptions") {
          openSubscriptionDialog(null);
        } else {
          openAccountDialog(null);
        }
      }
    }
  });

  // ================================================================
  // Mobile Drawer Controls
  // ================================================================
  const sidebarEl = document.getElementById("console-sidebar");
  const drawerBackdrop = document.getElementById("drawer-backdrop");
  const drawerOpenBtn = document.getElementById("btn-drawer-open");

  function openDrawer() {
    closeAllMenus();
    sidebarEl.classList.add("drawer-open");
    drawerBackdrop.hidden = false;
    drawerOpenBtn.setAttribute("aria-expanded", "true");
  }

  function closeDrawer() {
    sidebarEl.classList.remove("drawer-open");
    drawerBackdrop.hidden = true;
    drawerOpenBtn.setAttribute("aria-expanded", "false");
  }

  drawerOpenBtn.addEventListener("click", openDrawer);
  document.getElementById("btn-drawer-close").addEventListener("click", closeDrawer);
  drawerBackdrop.addEventListener("click", closeDrawer);

  // ================================================================
  // Glisse Visual Effects, Motion Helpers & Top-Layer Dialog Exit
  // ================================================================
  const PLUS_ICON_SVG = '<svg class="lg-btn-icon" aria-hidden="true"><use href="#ic-plus"/></svg>';
  const MORE_ICON_SVG = '<svg width="15" height="15" aria-hidden="true"><use href="#ic-more"/></svg>';
  const CHEVRON_ICON_SVG = '<svg width="10" height="10" aria-hidden="true"><use href="#ic-chevron"/></svg>';

  function emptyStateCTA(text, btnId, btnLabel, extraHtml = "") {
    const btn = `<button type="button" class="lg-button lg-button-add" data-size="md" data-icon="true" id="${btnId}">${PLUS_ICON_SVG}<span>${btnLabel}</span></button>`;
    const actions = extraHtml ? `<div style="display:flex;gap:10px;flex-wrap:wrap;">${btn}${extraHtml}</div>` : btn;
    return `<div class="empty-state empty-state-cta"><div>${text}</div>${actions}</div>`;
  }

  function createDialogSubmitGuard({ dialog, submitBtnId, errorEl, fallbackError, smoothClose = false, onClose }) {
    let seq = 0;
    let busySeq = -1;
    const getBtn = () => document.getElementById(submitBtnId);
    dialog.addEventListener("close", () => {
      seq += 1;
      setButtonLoading(getBtn(), false);
      onClose?.();
    });
    return {
      get seq() { return seq; },
      beginOpen() {
        if (dialog.hasAttribute("data-closing")) {
          dialog.removeAttribute("data-closing");
          if (dialog.open) dialog.close();
        }
        seq += 1;
        setButtonLoading(getBtn(), false);
        return seq;
      },
      bump() { seq += 1; },
      isBusy() { return busySeq === seq; },
      async run(loadingLabel, work) {
        const openSeq = seq;
        if (busySeq === openSeq) return;
        busySeq = openSeq;
        const btn = getBtn();
        setButtonLoading(btn, true, loadingLabel);
        const closeIfCurrent = () => {
          if (openSeq !== seq || !dialog.open) return;
          if (smoothClose) closeDialogSmooth(dialog);
          else dialog.close();
        };
        try {
          await work(closeIfCurrent);
        } catch (err) {
          if (openSeq === seq && dialog.open) {
            errorEl.textContent = err.message || fallbackError;
          } else if (err.status !== 401) {
            notify(err.message || fallbackError);
          }
        } finally {
          if (busySeq === openSeq) busySeq = 0;
          if (openSeq === seq) setButtonLoading(btn, false);
        }
      }
    };
  }
  const SUPPORTS_SIBLING_INDEX = Boolean(window.CSS?.supports?.("animation-delay: calc(sibling-index() * 0.1s)"));
  const reducedMotionQuery = window.matchMedia?.("(prefers-reduced-motion: reduce)");

  function prefersReducedMotion() {
    return Boolean(reducedMotionQuery?.matches);
  }

  function applySiblingIndices(container) {
    if (!container || SUPPORTS_SIBLING_INDEX) return;
    Array.from(container.children).forEach((el, idx) => {
      el.style.setProperty("--sibling-index", String(idx + 1));
    });
  }

  function triggerLoginShake() {
    if (prefersReducedMotion()) return;
    const card = document.querySelector(".login-card");
    if (!card) return;
    card.classList.remove("shake");
    void card.offsetWidth;
    card.classList.add("shake");
  }

  function syncSidebarActivePill() {
    const nav = document.getElementById("sidebar-nav");
    const pill = document.getElementById("sidebar-active-pill");
    if (!nav || !pill) return;
    const activeItem = nav.querySelector('.sidebar-item[aria-current="page"]');
    if (!activeItem || !activeItem.offsetHeight) {
      nav.classList.remove("has-pill");
      return;
    }
    const navRect = nav.getBoundingClientRect();
    const itemRect = activeItem.getBoundingClientRect();
    if (!navRect.height || !itemRect.height) return;
    const y = itemRect.top - navRect.top + nav.scrollTop;
    pill.style.setProperty("--pill-y", `${Math.round(y)}px`);
    pill.style.setProperty("--pill-h", `${Math.round(itemRect.height)}px`);
    nav.classList.add("has-pill");
  }

  function setupGlissePointerEffects() {
    const loginCard = document.querySelector(".login-card");
    if (loginCard) loginCard.setAttribute("data-glint", "true");

    let activePressedBtn = null;
    let glintTarget = null;
    let glintRect = null;
    let glintX = 0;
    let glintY = 0;
    let glintFrame = 0;
    const resetGlintRect = () => { glintTarget = null; };

    // Measure the hovered element once (re-measured on enter/scroll/resize) and batch writes to one per frame.
    document.addEventListener("pointermove", (e) => {
      const target = e.target.closest?.('.lg-button, .lg-glass[data-glint="true"]');
      if (!target) return;
      if (target !== glintTarget) {
        glintTarget = target;
        glintRect = target.getBoundingClientRect();
      }
      glintX = e.clientX;
      glintY = e.clientY;
      if (glintFrame) return;
      glintFrame = requestAnimationFrame(() => {
        glintFrame = 0;
        if (!glintTarget || !glintRect?.width || !glintRect.height) return;
        glintTarget.style.setProperty("--lg-x", `${Math.round(glintX - glintRect.left)}px`);
        glintTarget.style.setProperty("--lg-y", `${Math.round(glintY - glintRect.top)}px`);
      });
    }, { passive: true });
    document.addEventListener("pointerover", resetGlintRect, { passive: true });
    window.addEventListener("scroll", resetGlintRect, { passive: true, capture: true });

    document.addEventListener("pointerdown", (e) => {
      const btn = e.target.closest?.(".lg-button");
      if (!btn || btn.disabled) return;
      const rect = btn.getBoundingClientRect();
      btn.style.setProperty("--lg-x", `${Math.round(e.clientX - rect.left)}px`);
      btn.style.setProperty("--lg-y", `${Math.round(e.clientY - rect.top)}px`);
      btn.setAttribute("data-pressed", "");
      activePressedBtn = btn;
    });

    const releasePressed = () => {
      if (activePressedBtn) {
        activePressedBtn.removeAttribute("data-pressed");
        activePressedBtn = null;
      }
    };

    document.addEventListener("pointerup", releasePressed);
    document.addEventListener("pointercancel", releasePressed);
    window.addEventListener("blur", releasePressed);
    window.addEventListener("resize", () => {
      resetGlintRect();
      requestAnimationFrame(syncSidebarActivePill);
    }, { passive: true });
  }

  let supportsDisplayTransition;
  function canTransitionDisplay() {
    if (supportsDisplayTransition !== undefined) return supportsDisplayTransition;
    if (!window.CSS?.supports?.("transition-behavior", "allow-discrete") || !document.body) {
      return false;
    }
    const probe = document.createElement("div");
    probe.style.cssText = "transition: display 1s allow-discrete !important; display: block;";
    document.body.appendChild(probe);
    getComputedStyle(probe).display;
    probe.style.display = "none";
    supportsDisplayTransition = getComputedStyle(probe).display === "block";
    probe.remove();
    return supportsDisplayTransition;
  }

  function supportsTopLayerExit() {
    return Boolean(window.CSS?.supports?.("overlay", "auto") && canTransitionDisplay());
  }

  async function closeDialogSmooth(dialog) {
    if (!dialog?.open) return;
    if (prefersReducedMotion() || supportsTopLayerExit()) {
      dialog.close();
      return;
    }
    if (dialog.hasAttribute("data-closing")) return;
    dialog.setAttribute("data-closing", "");
    const animations = dialog.getAnimations ? dialog.getAnimations({ subtree: true }) : [];
    if (animations.length > 0) {
      await Promise.race([
        Promise.allSettled(animations.map((a) => a.finished)),
        new Promise((r) => setTimeout(r, 420))
      ]);
    }
    if (!dialog.hasAttribute("data-closing")) return;
    dialog.removeAttribute("data-closing");
    if (dialog.open) dialog.close();
  }

  setupGlissePointerEffects();

  // ================================================================
  // Screen & Sidebar Tab Navigation
  // ================================================================
  function applyScreenState(name) {
    document.querySelectorAll(".screen").forEach((s) => s.classList.toggle("active", s.id === `screen-${name}`));
    if (name === "console") {
      requestAnimationFrame(() => {
        syncSidebarActivePill();
        document.getElementById(`${state.activeTab}-heading`)?.focus();
      });
    }
  }

  function showScreen(name) {
    closeAllMenus();
    closeDrawer();
    const target = document.getElementById(`screen-${name}`);
    const alreadyActive = target?.classList.contains("active");
    const canVT = typeof document.startViewTransition === "function" &&
      !prefersReducedMotion() &&
      !alreadyActive &&
      document.documentElement.dataset.booting !== "1";

    if (canVT) {
      document.startViewTransition(() => applyScreenState(name));
    } else {
      applyScreenState(name);
    }
  }

  function switchTab(tabName) {
    if (!TAB_TITLES[tabName]) return;
    closeAllMenus();
    closeDrawer();
    state.activeTab = tabName;
    writeSavedTab(tabName);
    document.querySelectorAll(".sidebar-item[data-tab]").forEach((btn) => {
      if (btn.dataset.tab === tabName) {
        btn.setAttribute("aria-current", "page");
      } else {
        btn.removeAttribute("aria-current");
      }
    });
    document.querySelectorAll("[data-no-reveal]").forEach((el) => { delete el.dataset.noReveal; });
    if (dirtyTabs.has(tabName)) renderTab(tabName);
    document.querySelectorAll(".sub-tab").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `tab-${tabName}`);
    });
    document.getElementById("mobile-page-title").textContent = TAB_TITLES[tabName];
    requestAnimationFrame(syncSidebarActivePill);
    const loader = TAB_LOADERS[tabName];
    if (loader) loadTabDataOnce(tabName, loader);
  }

  const TAB_LOADERS = {
    audit: loadAuditLogs,
    admins: loadAdminOps,
    releases: loadReleases
  };

  // Short TTL + in-flight dedupe so rapid tab hopping never refetches the same list; failed loads retry next time.
  function loadTabDataOnce(tabName, loader) {
    const entry = tabLoadState.get(tabName);
    if (entry?.promise) return entry.promise;
    if (entry && Date.now() - entry.at < TAB_LOAD_TTL_MS) return Promise.resolve(true);
    const promise = loader(true).catch(() => false).then((ok) => {
      if (tabLoadState.get(tabName)?.promise === promise) {
        tabLoadState.set(tabName, { at: ok ? Date.now() : 0, promise: null });
      }
      return ok;
    });
    tabLoadState.set(tabName, { at: 0, promise });
    return promise;
  }

  document.querySelectorAll(".sidebar-item[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  // ================================================================
  // Login Form (Real /api/v1/auth/login + Optional Demo Mode)
  // ================================================================
  const loginForm = document.getElementById("admin-login-form");
  const accountInput = document.getElementById("login-account");
  const pwInput = document.getElementById("login-password");
  const loginErr = document.getElementById("login-error");
  const loginSubmitBtn = document.getElementById("login-submit");
  const demoHintBox = document.getElementById("login-demo-hint");

  if (FORCE_DEMO || STANDALONE_DEMO_FALLBACK) {
    accountInput.value = "winjay@ygvpn.example";
    pwInput.value = "yg-admin-2026";
  }

  document.getElementById("pw-toggle").addEventListener("click", (e) => {
    const show = pwInput.type === "password";
    pwInput.type = show ? "text" : "password";
    e.currentTarget.textContent = show ? "隐藏" : "显示";
    e.currentTarget.setAttribute("aria-pressed", String(show));
  });

  async function enterDemoMode(toastMsg) {
    state.mode = "demo";
    state.currentUser = null;
    demoHintBox.hidden = true;
    loginErr.textContent = "";
    await loadBootstrap(true);
    showScreen("console");
    notify(toastMsg || "已进入本地演示模式（所有更改仅保存在当前页面）");
  }

  document.getElementById("btn-enter-demo").addEventListener("click", () => {
    enterDemoMode();
  });

  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const identifier = accountInput.value.trim();
    const password = pwInput.value;
    if (!identifier || !password) {
      loginErr.textContent = "请输入管理员账号与密码。";
      triggerLoginShake();
      return;
    }

    if (FORCE_DEMO) {
      await enterDemoMode("已进入演示模式");
      return;
    }

    loginErr.textContent = "";
    demoHintBox.hidden = true;
    setButtonLoading(loginSubmitBtn, true, "登录中…");

    try {
      const res = await apiRequest("/api/v1/auth/login", {
        method: "POST",
        skipAuth: true,
        body: { identifier, password, clientType: "web-admin" }
      });
      state.mode = "live";
      state.currentUser = res.user;
      purgeLegacyBrowserTokens();
      await loadBootstrap(true);
      switchTab(state.activeTab);
      showScreen("console");
      notify(`欢迎回来，${res.user?.username || identifier}`);
    } catch (err) {
      const unavailable = err.code === "network_error" || err.code === "api_unavailable" || err.status === 404 || err.status === 405;
      if (unavailable && STANDALONE_DEMO_FALLBACK) {
        await enterDemoMode("当前为本地静态预览，已自动载入演示数据");
      } else {
        loginErr.textContent = err.message || "登录失败，请检查账号和密码";
        triggerLoginShake();
        if (unavailable) {
          demoHintBox.hidden = false;
        }
      }
    } finally {
      setButtonLoading(loginSubmitBtn, false);
    }
  });

  // ================================================================
  // Admin Profile Menu & Header Actions
  // ================================================================
  document.getElementById("menu-open-add").addEventListener("click", () => {
    closeAllMenus();
    closeDrawer();
    openAccountDialog(null);
  });

  const profileCapsuleBtn = document.querySelector(".profile-capsule");
  const menuRefreshSyncBtn = document.getElementById("menu-refresh-sync");
  const menuSignoutBtn = document.getElementById("menu-signout");

  function setProfileLoading(loading, statusLabel) {
    if (!profileCapsuleBtn) return;
    const roleEl = document.getElementById("admin-role");
    if (loading) {
      profileCapsuleBtn.dataset.loading = "true";
      profileCapsuleBtn.disabled = true;
      if (menuRefreshSyncBtn) menuRefreshSyncBtn.disabled = true;
      if (menuSignoutBtn) menuSignoutBtn.disabled = true;
      if (roleEl && statusLabel) roleEl.textContent = statusLabel;
    } else {
      delete profileCapsuleBtn.dataset.loading;
      profileCapsuleBtn.disabled = false;
      if (menuRefreshSyncBtn) menuRefreshSyncBtn.disabled = false;
      if (menuSignoutBtn) menuSignoutBtn.disabled = false;
      if (roleEl) roleEl.textContent = state.currentUser?.role || "管理员";
    }
  }

  async function handleManualRefresh() {
    if (profileCapsuleBtn?.dataset.loading === "true") return;
    closeAllMenus();
    const mobileBtn = document.getElementById("btn-mobile-refresh");
    setButtonLoading(mobileBtn, true);
    setProfileLoading(true, "同步中…");
    try {
      const tabLoader = TAB_LOADERS[state.activeTab];
      await Promise.all([
        loadBootstrap(false, { forceRefresh: true }),
        tabLoader ? tabLoader(true) : null
      ]);
    } catch (err) {
      if (err.status !== 401) notify(err.message || "同步失败");
    } finally {
      setButtonLoading(mobileBtn, false);
      setProfileLoading(false);
    }
  }

  menuRefreshSyncBtn.addEventListener("click", handleManualRefresh);
  document.getElementById("btn-mobile-refresh").addEventListener("click", handleManualRefresh);
  document.getElementById("btn-refresh-audit").addEventListener("click", () => loadAuditLogs(false));

  menuSignoutBtn.addEventListener("click", async () => {
    if (profileCapsuleBtn?.dataset.loading === "true") return;
    closeAllMenus();
    closeDrawer();
    setProfileLoading(true, "退出中…");
    try {
      if (state.mode === "live") {
        try {
          await apiRequest("/api/v1/auth/logout", { method: "POST", silentAuth: true });
        } catch (_) {}
      }
      resetSessionUI({ broadcast: true });
    } finally {
      setProfileLoading(false);
    }
  });

  // ================================================================
  // Rendering Helpers
  // ================================================================
  function renderSidebarMeta() {
    const user = state.currentUser || { username: "admin", email: "", role: "管理员" };
    const initial = (user.username || "A").slice(0, 1).toUpperCase();
    document.getElementById("admin-avatar").textContent = initial;
    document.getElementById("admin-name").textContent = user.username || "admin";
    if (profileCapsuleBtn?.dataset.loading !== "true") {
      document.getElementById("admin-role").textContent = user.role || "管理员";
    }
    document.getElementById("admin-email-label").textContent = user.email || user.username || "";

    document.getElementById("sidebar-demo-label").hidden = state.mode !== "demo";

    const totalDevices = state.accounts.reduce((sum, acc) => sum + (acc.devices?.length || 0), 0);
    document.getElementById("nav-count-accounts").textContent = String(state.accounts.length);
    document.getElementById("nav-count-nodes").textContent = String(state.nodes.length);
    const navSubCount = document.getElementById("nav-count-subscriptions");
    if (navSubCount) navSubCount.textContent = String(state.subscriptions.length);
    document.getElementById("nav-count-devices").textContent = String(totalDevices);
    document.getElementById("nav-count-admins").textContent = String(state.admins.length);
  }

  function renderFilterMenu() {
    const menu = document.getElementById("filter-menu");
    const label = document.getElementById("filter-btn-label").querySelector("span");
    const activeNode = state.nodes.find((n) => n.id === state.filterNodeId);
    if (state.filterNodeId && !activeNode) {
      state.filterNodeId = null;
    }
    label.textContent = activeNode ? `节点：${activeNode.name}` : "全部节点";

    menu.innerHTML = `
      <div class="lg-menu-label">按授权节点筛选</div>
      <button type="button" class="lg-menu-item" role="menuitemradio" aria-checked="${!state.filterNodeId}" data-pick-filter="">
        <span class="lg-menu-item-left"><span class="lg-menu-check">${!state.filterNodeId ? "✓" : ""}</span><span>全部节点</span></span>
        <span class="mono" style="font-size:var(--type-meta);color:var(--lg-subtle);">${state.accounts.length}</span>
      </button>
      <div class="lg-menu-sep" role="separator"></div>
      ${state.nodes.map((n) => {
        const count = state.accounts.filter((a) => (a.nodeIds || []).includes(n.id)).length;
        const active = state.filterNodeId === n.id;
        return `
          <button type="button" class="lg-menu-item" role="menuitemradio" aria-checked="${active}" data-pick-filter="${escapeHtml(n.id)}">
            <span class="lg-menu-item-left">
              <span class="lg-menu-check">${active ? "✓" : ""}</span>
              ${flagIcon(n.regionCode)}
              <span>${escapeHtml(n.name)}</span>
            </span>
            <span class="mono" style="font-size:var(--type-meta);color:var(--lg-subtle);">${count}</span>
          </button>
        `;
      }).join("")}
    `;

    menu.querySelectorAll("[data-pick-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.filterNodeId = btn.dataset.pickFilter || null;
        closeAllMenus();
        renderAll();
      });
    });
  }

  function renderAccounts() {
    const container = document.getElementById("accounts-list");
    const q = state.searchQuery.trim().toLowerCase();
    const rows = state.accounts.filter((a) => {
      const nids = a.nodeIds || [];
      const byNode = !state.filterNodeId || nids.includes(state.filterNodeId);
      const byText = !q ||
        (a.username || "").toLowerCase().includes(q) ||
        (a.email || "").toLowerCase().includes(q) ||
        (a.role || "").toLowerCase().includes(q);
      return byNode && byText;
    });

    if (!rows.length) {
      if (!state.accounts.length && !q && !state.filterNodeId) {
        container.innerHTML = emptyStateCTA("暂无用户", "btn-empty-add-account", "新增用户");
      } else {
        container.innerHTML = `<div class="empty-state">没有匹配的用户</div>`;
      }
    } else {
      container.innerHTML = rows.map((acc) => {
        const nids = acc.nodeIds || [];
        const assignedNodes = state.nodes.filter((n) => nids.includes(n.id));
        const chipsHTML = assignedNodes.map((n) => {
          const chipCls = n.status === "maintenance" ? "maint" : n.status === "offline" ? "offline" : "";
          const suffix = n.status === "maintenance" ? " · 维护" : n.status === "offline" ? " · 已停用" : "";
          return `
            <span class="node-chip ${chipCls}">
              ${flagIcon(n.regionCode)}
              <span>${escapeHtml(n.name)}${suffix}</span>
            </span>
          `;
        }).join("");

        const sids = acc.subscriptionIds || [];
        const assignedSubs = state.subscriptions.filter((s) => sids.includes(s.id));
        const subChipsHTML = assignedSubs.map((s) => {
          const disabledCls = s.status === "disabled" ? "disabled" : "";
          const suffix = s.status === "disabled" ? " · 停用" : "";
          return `
            <span class="sub-chip ${disabledCls}">
              <span>${escapeHtml(s.name)}${suffix}</span>
            </span>
          `;
        }).join("");

        const assignMenuId = `assign-menu-${acc.id}`;
        const assignSubMenuId = `assign-sub-menu-${acc.id}`;
        const moreMenuId = `more-menu-${acc.id}`;
        const isDisabled = acc.status === "disabled";
        const devs = acc.devices || [];
        const traffic = normalizeTrafficTotals(acc.monthlyTraffic);
        const trafficTitle = `统计月份：${traffic.periodMonth}\n下行 ↓ ${formatBytes(traffic.rxBytes)} · 上行 ↑ ${formatBytes(traffic.txBytes)}`;

        return `
          <div class="account-row ${isDisabled ? "disabled-row" : ""}">
            <div class="user-cell">
              ${renderUserAvatar(acc.avatarId, acc.username)}
              <div class="user-text">
                <div class="user-name">
                  <span>${escapeHtml(acc.username)}</span>
                  <span class="role-chip">${escapeHtml(acc.role || "成员")}</span>
                  ${isDisabled ? '<span class="role-chip disabled">已停用</span>' : ""}
                </div>
                <div class="user-email">${escapeHtml(acc.email)}</div>
              </div>
            </div>

            <div class="nodes-cell">
              <div class="account-assign-stack">
                <div class="account-assign-row">
                  ${chipsHTML || '<span style="font-size:var(--type-meta);color:var(--lg-subtle);">暂未分配节点</span>'}
                  <div class="lg-menu-anchor">
                    <button type="button" class="assign-trigger" data-menu-trigger="${escapeHtml(assignMenuId)}" aria-haspopup="menu" aria-expanded="false">
                      <span>节点</span>
                      ${CHEVRON_ICON_SVG}
                    </button>
                    <div class="lg-menu-card" id="${escapeHtml(assignMenuId)}" data-menu-kind="acc-nodes" data-entity-id="${escapeHtml(acc.id)}" data-align="start" role="menu" aria-label="为 ${escapeHtml(acc.username)} 分配节点"></div>
                  </div>
                </div>
                ${state.subscriptions.length > 0 || assignedSubs.length > 0 ? `
                <div class="account-assign-row">
                  ${subChipsHTML || '<span style="font-size:var(--type-meta);color:var(--lg-subtle);">未分配订阅</span>'}
                  <div class="lg-menu-anchor">
                    <button type="button" class="assign-trigger sub-trigger" data-menu-trigger="${escapeHtml(assignSubMenuId)}" aria-haspopup="menu" aria-expanded="false">
                      <span>订阅</span>
                      ${CHEVRON_ICON_SVG}
                    </button>
                    <div class="lg-menu-card" id="${escapeHtml(assignSubMenuId)}" data-menu-kind="acc-subs" data-entity-id="${escapeHtml(acc.id)}" data-align="start" role="menu" aria-label="为 ${escapeHtml(acc.username)} 分配订阅"></div>
                  </div>
                </div>` : ""}
              </div>
            </div>

            <div class="traffic-cell mono ${traffic.totalBytes === 0 ? "is-zero" : ""}" title="${escapeHtml(trafficTitle)}">${escapeHtml(formatBytes(traffic.totalBytes))}</div>

            <div class="device-cell mono">${devs.length} / ${acc.maxDevices} 台</div>

            <div class="row-actions-cell">
              <div class="lg-menu-anchor">
                <button type="button" class="lg-button" data-size="icon" data-variant="ghost" data-menu-trigger="${escapeHtml(moreMenuId)}" aria-haspopup="menu" aria-expanded="false" aria-label="${escapeHtml(acc.username)} 更多操作">
                  ${MORE_ICON_SVG}
                </button>
                <div class="lg-menu-card" id="${escapeHtml(moreMenuId)}" role="menu" aria-label="${escapeHtml(acc.username)} 操作菜单">
                  <button type="button" class="lg-menu-item" role="menuitem" data-open-detail="${escapeHtml(acc.id)}">
                    <span class="lg-menu-item-left">查看流量与设备</span>
                  </button>
                  <button type="button" class="lg-menu-item" role="menuitem" data-edit-acc="${escapeHtml(acc.id)}">
                    <span class="lg-menu-item-left">编辑 / 重置密码</span>
                  </button>
                  <div class="lg-menu-sep" role="separator"></div>
                  <button type="button" class="lg-menu-item" role="menuitem" data-destructive="true" data-delete-acc="${escapeHtml(acc.id)}">
                    <span class="lg-menu-item-left">删除用户</span>
                  </button>
                </div>
              </div>
            </div>
          </div>
        `;
      }).join("");
    }

    const totalDevs = state.accounts.reduce((s, a) => s + (a.devices?.length || 0), 0);
    const onlineCount = state.nodes.filter((n) => n.status === "online").length;
    const accountsMonthlyBytes = state.accounts.reduce((s, a) => s + normalizeTrafficTotals(a.monthlyTraffic).totalBytes, 0);
    const totalMonthlyBytes = typeof state.stats?.totalMonthlyTrafficBytes === "number" && state.mode === "live"
      ? state.stats.totalMonthlyTrafficBytes
      : accountsMonthlyBytes;
    document.getElementById("summary-text").textContent =
      `${state.accounts.length} 位用户 · ${onlineCount}/${state.nodes.length} 节点在线 · ${totalDevs} 台设备 · 本月流量 ${formatBytes(totalMonthlyBytes)}`;
    document.getElementById("footer-sync-meta").textContent = state.mode === "demo"
      ? "演示数据"
      : state.lastSyncedAt
        ? `同步于 ${formatLocalDateTime(state.lastSyncedAt.toISOString()).slice(11)}`
        : "";

  }

  // One delegated listener for the whole list instead of re-binding every row button on each render.
  document.getElementById("accounts-list").addEventListener("click", (e) => {
    const hit = (sel) => {
      const el = e.target.closest(sel);
      return el && !el.disabled ? el : null;
    };
    let btn;
    if (hit("#btn-empty-add-account")) {
      openAccountDialog(null);
    } else if ((btn = hit("[data-toggle-node]"))) {
      e.stopPropagation();
      const [accId, nodeId] = btn.dataset.toggleNode.split("|");
      handleToggleAccountNode(accId, nodeId);
    } else if ((btn = hit("[data-toggle-sub]"))) {
      e.stopPropagation();
      const [accId, subId, menuId] = btn.dataset.toggleSub.split("|");
      handleToggleAccountSubscription(accId, subId, menuId);
    } else if ((btn = hit("[data-open-detail]"))) {
      closeAllMenus();
      openDetailDialog(btn.dataset.openDetail);
    } else if ((btn = hit("[data-edit-acc]"))) {
      closeAllMenus();
      const acc = state.accounts.find((a) => a.id === btn.dataset.editAcc);
      if (acc) openAccountDialog(acc);
    } else if ((btn = hit("[data-delete-acc]"))) {
      closeAllMenus();
      const acc = state.accounts.find((a) => a.id === btn.dataset.deleteAcc);
      if (!acc) return;
      openConfirmDialog({
        title: `删除用户「${acc.username}」`,
        message: `确定要删除用户 ${acc.username}（${acc.email}）吗？`,
        note: "其已绑定设备与节点权限将同步清除。",
        confirmText: "删除",
        onConfirm: () => deleteAccount(acc)
      });
    }
  });

  async function handleToggleAccountNode(accId, nodeId, requestedAssignment) {
    const acc = state.accounts.find((a) => a.id === accId);
    const node = state.nodes.find((n) => n.id === nodeId);
    if (!acc || !node) return;
    const key = `toggle:${accId}:${nodeId}`;
    if (state.busyKeys.has(key)) return;

    const currentlyAssigned = (acc.nodeIds || []).includes(nodeId);
    const fromMembersDialog = requestedAssignment !== undefined;
    if (currentlyAssigned === requestedAssignment) return;
    const originTab = state.activeTab;
    state.busyKeys.add(key);

    try {
      if (state.mode === "demo") {
        if (currentlyAssigned) {
          acc.nodeIds = acc.nodeIds.filter((id) => id !== nodeId);
          if (acc.defaultNodeId === nodeId) acc.defaultNodeId = acc.nodeIds[0] || null;
          acc.syncVersion = (acc.syncVersion || 1) + 1;
          pushDemoAudit("admin.account_node_revoked", "user", acc.username, { nodeId });
        } else {
          acc.nodeIds = [...acc.nodeIds, nodeId];
          if (!acc.defaultNodeId) acc.defaultNodeId = nodeId;
          acc.syncVersion = (acc.syncVersion || 1) + 1;
          pushDemoAudit("admin.account_node_granted", "user", acc.username, { nodeId });
        }
        syncDemoAssignedCounts();
      } else {
        const res = await apiRequest(`/api/v1/admin/accounts/${encodeURIComponent(accId)}/nodes/${encodeURIComponent(nodeId)}`, {
          method: currentlyAssigned ? "DELETE" : "PUT",
          body: currentlyAssigned ? undefined : {}
        });
        const current = state.accounts.find((a) => a.id === accId);
        if (current && res.syncVersion >= (current.syncVersion || 0)) {
          current.nodeIds = res.nodeIds;
          current.defaultNodeId = res.defaultNodeId ?? null;
          current.syncVersion = res.syncVersion;
        }
      }

      state.busyKeys.delete(key);
      renderAll();

      // Keep the assign menu open only when the user stayed on the same tab with open intent
      if (!fromMembersDialog) {
        reopenMenuCard(`assign-menu-${acc.id}`, originTab);
      }

      notify(
        currentlyAssigned
          ? `已收回 ${acc.username} 的「${node.name}」权限（v${acc.syncVersion}）`
          : `已为 ${acc.username} 分配「${node.name}」（v${acc.syncVersion}）`
      );
    } catch (err) {
      state.busyKeys.delete(key);
      renderAccounts();
      if (fromMembersDialog) throw err;
      if (err.status !== 401) notify(err.message || "更新节点授权失败");
    }
  }

  function syncLocalSubBindingsFromAccounts() {
    for (const sub of state.subscriptions) {
      const uids = state.accounts
        .filter((a) => (a.subscriptionIds || []).includes(sub.id))
        .map((a) => a.id);
      sub.assignedUserIds = uids;
      sub.assignedCount = uids.length;
    }
  }

  function syncLocalAccountBindingsFromSub(sub) {
    const uidSet = new Set(sub.assignedUserIds || []);
    for (const acc of state.accounts) {
      const cur = new Set(acc.subscriptionIds || []);
      if (uidSet.has(acc.id)) cur.add(sub.id);
      else cur.delete(sub.id);
      acc.subscriptionIds = [...cur];
    }
  }

  function reopenMenuCard(menuId, expectedTab) {
    if (!menuId) return;
    if (expectedTab && state.activeTab !== expectedTab) return;
    if (intendedOpenMenuId !== menuId || intendedOpenMenuTab !== state.activeTab) return;
    if (document.querySelector("dialog[open]")) return;
    const menu = document.getElementById(menuId);
    const trig = document.querySelector(`[data-menu-trigger="${cssEscape(menuId)}"]`);
    if (!menu || !trig) return;
    const panel = menu.closest(".sub-tab");
    if (panel && !panel.classList.contains("active")) return;
    fillLazyMenu(menu);
    menu.classList.add("open");
    trig.setAttribute("aria-expanded", "true");
    positionMenuCard(menu, trig);
  }

  const MENU_CHECK_SPINNER = '<span class="lg-spinner lg-spinner-sm" aria-hidden="true"></span>';

  // Assign menus are filled only when opened: rows carry an empty shell, so list DOM is O(rows) not O(rows × items).
  function buildLazyMenuHTML(kind, entityId, menuId) {
    if (kind === "sub-users") {
      const sub = state.subscriptions.find((s) => s.id === entityId);
      if (!sub) return "";
      const assignedIds = new Set(sub.assignedUserIds || []);
      return `<div class="lg-menu-label">分配「${escapeHtml(sub.name)}」给用户</div>` + (state.accounts.length ? state.accounts.map((acc) => {
        const checked = assignedIds.has(acc.id);
        const busy = state.busyKeys.has(`toggle-sub:${acc.id}:${sub.id}`);
        return `
          <button type="button" class="lg-menu-item" role="menuitemcheckbox" aria-checked="${checked}" data-sub-toggle-user="${escapeHtml(acc.id)}|${escapeHtml(sub.id)}|${escapeHtml(menuId)}" ${busy ? "disabled" : ""}>
            <span class="lg-menu-item-left">
              <span class="lg-menu-check">${busy ? MENU_CHECK_SPINNER : (checked ? "✓" : "")}</span>
              <span>${escapeHtml(acc.username)}</span>
            </span>
            <span style="font-size:var(--type-caption);color:var(--lg-subtle);">${escapeHtml(acc.role || "成员")}</span>
          </button>
        `;
      }).join("") : '<div class="lg-menu-label">暂无可分配用户</div>');
    }

    const acc = state.accounts.find((a) => a.id === entityId);
    if (!acc) return "";
    if (kind === "acc-nodes") {
      const nids = acc.nodeIds || [];
      return `<div class="lg-menu-label">为 ${escapeHtml(acc.username)} 指定可用节点</div>` + state.nodes.map((n) => {
        const checked = nids.includes(n.id);
        const badge = getLatencyBadge(n);
        const busy = state.busyKeys.has(`toggle:${acc.id}:${n.id}`);
        return `
          <button type="button" class="lg-menu-item" role="menuitemcheckbox" aria-checked="${checked}" data-toggle-node="${escapeHtml(acc.id)}|${escapeHtml(n.id)}" ${busy ? "disabled" : ""}>
            <span class="lg-menu-item-left">
              <span class="lg-menu-check">${busy ? MENU_CHECK_SPINNER : (checked ? "✓" : "")}</span>
              ${flagIcon(n.regionCode)}
              <span>${escapeHtml(n.name)}</span>
            </span>
            <span class="mono" style="font-size:var(--type-caption);color:${badge.colorVar};">${escapeHtml(badge.text)}</span>
          </button>
        `;
      }).join("");
    }
    if (kind === "acc-subs") {
      const sids = acc.subscriptionIds || [];
      return `<div class="lg-menu-label">为 ${escapeHtml(acc.username)} 指定可用订阅</div>` + state.subscriptions.map((s) => {
        const checked = sids.includes(s.id);
        const busy = state.busyKeys.has(`toggle-sub:${acc.id}:${s.id}`);
        return `
          <button type="button" class="lg-menu-item" role="menuitemcheckbox" aria-checked="${checked}" data-toggle-sub="${escapeHtml(acc.id)}|${escapeHtml(s.id)}|${escapeHtml(menuId)}" ${busy ? "disabled" : ""}>
            <span class="lg-menu-item-left">
              <span class="lg-menu-check">${busy ? MENU_CHECK_SPINNER : (checked ? "✓" : "")}</span>
              <span>${escapeHtml(s.name)}</span>
            </span>
            <span class="mono" style="font-size:var(--type-caption);color:${s.status === "disabled" ? "var(--lg-muted)" : "var(--lg-subtle)"};">${s.status === "disabled" ? "停用" : `${s.proxyCount} 节点`}</span>
          </button>
        `;
      }).join("");
    }
    return "";
  }

  function fillLazyMenu(menu) {
    const kind = menu?.dataset.menuKind;
    if (kind) menu.innerHTML = buildLazyMenuHTML(kind, menu.dataset.entityId, menu.id);
  }

  async function handleToggleAccountSubscription(accId, subId, reopenMenuId) {
    const acc = state.accounts.find((a) => a.id === accId);
    const sub = state.subscriptions.find((s) => s.id === subId);
    if (!acc || !sub) return;
    const key = `toggle-sub:${accId}:${subId}`;
    if (state.busyKeys.has(key)) return;

    const currentlyAssigned = (acc.subscriptionIds || []).includes(subId);
    const originTab = state.activeTab;
    state.busyKeys.add(key);
    if (state.mode !== "demo") {
      renderAccounts();
      renderSubscriptionsTable();
      reopenMenuCard(reopenMenuId, originTab);
    }

    try {
      if (state.mode === "demo") {
        acc.subscriptionIds = currentlyAssigned
          ? (acc.subscriptionIds || []).filter((id) => id !== subId)
          : [...(acc.subscriptionIds || []), subId];
        acc.syncVersion = (acc.syncVersion || 1) + 1;
        syncDemoAssignedCounts();
        pushDemoAudit(
          currentlyAssigned ? "admin.account_subscription_revoked" : "admin.account_subscription_granted",
          "user",
          acc.username,
          { subscriptionId: subId, subscriptionName: sub.name }
        );
      } else {
        const res = await apiRequest(
          `/api/v1/admin/accounts/${encodeURIComponent(accId)}/subscriptions/${encodeURIComponent(subId)}`,
          { method: currentlyAssigned ? "DELETE" : "PUT" }
        );
        const current = state.accounts.find((a) => a.id === accId);
        if (current && (res.syncVersion === undefined || res.syncVersion >= (current.syncVersion || 0))) {
          current.subscriptionIds = Array.isArray(res.subscriptionIds) ? res.subscriptionIds : [];
          if (res.syncVersion !== undefined) current.syncVersion = res.syncVersion;
          syncLocalSubBindingsFromAccounts();
        }
      }

      state.busyKeys.delete(key);
      renderAll();
      reopenMenuCard(reopenMenuId, originTab);

      const latestAcc = state.accounts.find((a) => a.id === accId) || acc;
      notify(
        currentlyAssigned
          ? `已收回 ${latestAcc.username} 的订阅「${sub.name}」（v${latestAcc.syncVersion}）`
          : `已为 ${latestAcc.username} 分配订阅「${sub.name}」（v${latestAcc.syncVersion}）`
      );
    } catch (err) {
      state.busyKeys.delete(key);
      renderAll();
      reopenMenuCard(reopenMenuId, originTab);
      if (err.status !== 401) notify(err.message || "更新订阅分配失败");
    }
  }

  // ================================================================
  // TAB 2.5: Clash Subscriptions List, Refresh, Status & User Assignment
  // ================================================================
  function formatSubExpire(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "";
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  }

  function formatSubscriptionUrlHost(rawUrl) {
    if (!rawUrl) return "";
    try {
      return new URL(rawUrl).host;
    } catch (_) {
      return "";
    }
  }

  function renderSubscriptionsTable() {
    const container = document.getElementById("subscriptions-list");
    const summaryEl = document.getElementById("subscriptions-summary-text");
    const metaEl = document.getElementById("subscriptions-meta-text");
    if (!container) return;

    const q = state.subSearchQuery.trim().toLowerCase();
    const rows = state.subscriptions.filter((s) => {
      if (!q) return true;
      const srcLabel = (SUB_SOURCE_LABELS[s.sourceType] || s.sourceType || "").toLowerCase();
      return (s.name || "").toLowerCase().includes(q) ||
        (s.id || "").toLowerCase().includes(q) ||
        srcLabel.includes(q);
    });

    if (!rows.length) {
      if (!state.subscriptions.length && !q) {
        container.innerHTML = emptyStateCTA("暂无公司导入订阅，支持上传 Clash YAML、直接粘贴或远程 URL 拉取", "btn-empty-add-sub", "新增订阅");
      } else {
        container.innerHTML = `<div class="empty-state">没有匹配的订阅</div>`;
      }
    } else {
      container.innerHTML = rows.map((sub) => {
        const isDisabled = sub.status === "disabled";
        const srcLabel = SUB_SOURCE_LABELS[sub.sourceType] || sub.sourceType || "上传文件";
        const assignedIds = new Set(sub.assignedUserIds || []);
        const assignedUsers = state.accounts.filter((a) => assignedIds.has(a.id));
        const userNames = assignedUsers.map((a) => a.username).join("、");
        const assignMenuId = `sub-assign-menu-${sub.id}`;
        const moreMenuId = `sub-more-menu-${sub.id}`;
        const statusBusy = state.busyKeys.has(`sub-status:${sub.id}`);
        const refreshBusy = state.busyKeys.has(`sub-refresh:${sub.id}`);

        const usedBytes = Math.max(0, Number(sub.uploadBytes || 0)) + Math.max(0, Number(sub.downloadBytes || 0));
        const totalBytes = Math.max(0, Number(sub.totalBytes || 0));
        const hasTraffic = totalBytes > 0 || usedBytes > 0;
        const pct = totalBytes > 0 ? Math.min(100, Math.round((usedBytes / totalBytes) * 1000) / 10) : 0;
        const level = pct >= 100 ? "exceeded" : pct >= 80 ? "warning" : "normal";
        const expireDate = formatSubExpire(sub.expireAt);

        let usageHtml = '<span class="sub-usage-empty">未上报流量</span>';
        if (hasTraffic) {
          usageHtml = `
            <div class="node-quota-figures mono">
              <strong>${escapeHtml(formatBytes(usedBytes))}</strong>
              ${totalBytes > 0 ? `<span class="node-quota-sep">/</span><span>${escapeHtml(formatBytes(totalBytes))}</span>` : ""}
            </div>
            ${totalBytes > 0 ? `<div class="node-quota-track"><span class="node-quota-fill ${level}" style="width:${Math.min(100, Math.max(pct > 0 ? 3 : 0, pct))}%;"></span></div>` : ""}
            ${expireDate ? `<div class="mono" style="font-size:var(--type-caption);color:var(--lg-subtle);">到期 ${escapeHtml(expireDate)}</div>` : ""}
          `;
        } else if (expireDate) {
          usageHtml = `<div class="mono" style="font-size:var(--type-meta);">到期 ${escapeHtml(expireDate)}</div>`;
        }

        const timeLabel = sub.sourceType === "url" && sub.lastFetchedAt
          ? `拉取于 ${formatRelativeTime(sub.lastFetchedAt)}`
          : `更新于 ${formatRelativeTime(sub.updatedAt)}`;
        const metaTitle = formatSubscriptionUrlHost(sub.sourceUrl) || sub.id;
        const subProbeSummary = summarizeSubscriptionProbeState(sub.id);

        return `
          <div class="sub-row ${isDisabled ? "disabled-row" : ""}" role="row">
            <div class="sub-cell-main" role="cell">
              <div class="sub-title-row">
                <button type="button" class="sub-title-btn" data-edit-sub="${escapeHtml(sub.id)}" title="点击编辑或重命名「${escapeHtml(sub.name)}」">${escapeHtml(sub.name)}</button>
                <span class="sub-source-badge ${escapeHtml(sub.sourceType || "upload")}">${escapeHtml(srcLabel)}</span>
                ${sub.isDefault ? '<span class="sub-default-badge">新用户默认</span>' : ""}
              </div>
              <div class="sub-meta-line mono" title="${escapeHtml(metaTitle)}">
                ${escapeHtml(sub.id)} · ${escapeHtml(timeLabel)}
              </div>
            </div>

            <div class="sub-stats-cell" role="cell">
              <button type="button" class="proto-chip sub-nodes-chip-btn mono" data-open-sub-nodes="${escapeHtml(sub.id)}" title="点击查看全部节点并测试延迟">${Number(sub.proxyCount || 0)} 节点</button>
              <span class="proto-chip mono">${Number(sub.groupCount || 0)} 组</span>
              <span class="proto-chip mono">${Number(sub.ruleCount || 0)} 规则</span>
              ${subProbeSummary ? `<button type="button" class="sub-latency-summary-chip ${subProbeSummary.cls} mono" data-open-sub-nodes="${escapeHtml(sub.id)}" title="${escapeHtml(subProbeSummary.title)}">${escapeHtml(subProbeSummary.text)}</button>` : ""}
            </div>

            <div class="sub-usage-cell" role="cell">
              ${usageHtml}
            </div>

            <div class="node-status-cell" role="cell">
              <div class="lg-segmented node-status-seg" role="group" aria-label="${escapeHtml(sub.name)} 状态">
                <button type="button" data-sub-status="active" data-sub-id="${escapeHtml(sub.id)}" aria-pressed="${!isDisabled}" ${statusBusy ? "disabled" : ""}>启用</button>
                <button type="button" data-sub-status="disabled" data-sub-id="${escapeHtml(sub.id)}" aria-pressed="${isDisabled}" ${statusBusy ? "disabled" : ""}>停用</button>
              </div>
            </div>

            <div class="node-users-cell" role="cell" title="${escapeHtml(userNames || "暂未分配用户")}">
              <div style="display:flex;align-items:center;gap:6px;justify-content:flex-start;">
                <span class="node-users-count mono ${assignedUsers.length === 0 ? "is-zero" : ""}">${assignedUsers.length} 人</span>
                <div class="lg-menu-anchor">
                  <button type="button" class="assign-trigger sub-trigger" data-menu-trigger="${escapeHtml(assignMenuId)}" aria-haspopup="menu" aria-expanded="false">
                    <span>分配</span>
                    ${CHEVRON_ICON_SVG}
                  </button>
                  <div class="lg-menu-card" id="${escapeHtml(assignMenuId)}" data-menu-kind="sub-users" data-entity-id="${escapeHtml(sub.id)}" role="menu" aria-label="为「${escapeHtml(sub.name)}」分配用户"></div>
                </div>
              </div>
              ${userNames ? `<span class="node-users-names">${escapeHtml(userNames)}</span>` : ""}
            </div>

            <div class="sub-actions-cell" role="cell">
              <button type="button" class="lg-button" data-size="sm" data-open-sub-nodes="${escapeHtml(sub.id)}" title="查看订阅节点列表并测试延迟">节点延迟</button>
              ${sub.sourceType === "url" ? `<button type="button" class="lg-button" data-size="sm" data-refresh-sub="${escapeHtml(sub.id)}" ${refreshBusy ? 'data-loading="true" disabled' : ""}>${refreshBusy ? '<span class="lg-spinner lg-spinner-sm" aria-hidden="true"></span><span>拉取中…</span>' : "拉取更新"}</button>` : ""}
              <div class="lg-menu-anchor">
                <button type="button" class="lg-button" data-size="icon" data-variant="ghost" data-menu-trigger="${escapeHtml(moreMenuId)}" aria-haspopup="menu" aria-expanded="false" aria-label="${escapeHtml(sub.name)} 更多操作">
                  ${MORE_ICON_SVG}
                </button>
                <div class="lg-menu-card" id="${escapeHtml(moreMenuId)}" role="menu" aria-label="${escapeHtml(sub.name)} 操作菜单">
                  <button type="button" class="lg-menu-item" role="menuitem" data-open-sub-nodes="${escapeHtml(sub.id)}">
                    <span class="lg-menu-item-left">查看节点与延迟</span>
                  </button>
                  <button type="button" class="lg-menu-item" role="menuitem" data-edit-sub="${escapeHtml(sub.id)}">
                    <span class="lg-menu-item-left">编辑 / 查看 YAML</span>
                  </button>
                  ${sub.sourceType === "url" ? `<button type="button" class="lg-menu-item" role="menuitem" data-refresh-sub="${escapeHtml(sub.id)}"><span class="lg-menu-item-left">拉取远程更新</span></button>` : ""}
                  <div class="lg-menu-sep" role="separator"></div>
                  <button type="button" class="lg-menu-item" role="menuitem" data-destructive="true" data-delete-sub="${escapeHtml(sub.id)}">
                    <span class="lg-menu-item-left">删除订阅</span>
                  </button>
                </div>
              </div>
            </div>
          </div>
        `;
      }).join("");
    }

    const activeCount = state.subscriptions.filter((s) => s.status === "active").length;
    const totalProxies = state.subscriptions.reduce((sum, s) => sum + Number(s.proxyCount || 0), 0);
    if (summaryEl) {
      summaryEl.textContent = q
        ? `显示 ${rows.length} / ${state.subscriptions.length} 条订阅 · ${activeCount} 启用中`
        : `共 ${state.subscriptions.length} 条订阅 · ${activeCount} 启用中`;
    }
    if (metaEl) {
      metaEl.textContent = `累计 ${totalProxies} 个订阅节点`;
    }

  }

  document.getElementById("subscriptions-list")?.addEventListener("click", (e) => {
    const hit = (sel) => {
      const el = e.target.closest(sel);
      return el && !el.disabled ? el : null;
    };
    let btn;
    if (hit("#btn-empty-add-sub")) {
      openSubscriptionDialog(null);
    } else if ((btn = hit("[data-sub-status]"))) {
      setSubscriptionStatus(btn.dataset.subId, btn.dataset.subStatus);
    } else if ((btn = hit("[data-sub-toggle-user]"))) {
      e.stopPropagation();
      const [accId, subId, menuId] = btn.dataset.subToggleUser.split("|");
      handleToggleAccountSubscription(accId, subId, menuId);
    } else if ((btn = hit("[data-open-sub-nodes]"))) {
      closeAllMenus();
      openSubscriptionNodesDialog(btn.dataset.openSubNodes);
    } else if ((btn = hit("[data-edit-sub]"))) {
      closeAllMenus();
      const sub = state.subscriptions.find((s) => s.id === btn.dataset.editSub);
      if (sub) openSubscriptionDialog(sub);
    } else if ((btn = hit("[data-refresh-sub]"))) {
      closeAllMenus();
      const sub = state.subscriptions.find((s) => s.id === btn.dataset.refreshSub);
      if (sub) refreshSubscription(sub);
    } else if ((btn = hit("[data-delete-sub]"))) {
      closeAllMenus();
      const sub = state.subscriptions.find((s) => s.id === btn.dataset.deleteSub);
      if (!sub) return;
      openConfirmDialog({
        title: `删除订阅「${sub.name}」`,
        message: `确定永久删除订阅 ${sub.name} 吗？`,
        note: "已分配该订阅的客户端下次同步时将自动移除此订阅。",
        confirmText: "删除",
        onConfirm: () => deleteSubscription(sub)
      });
    }
  });

  async function setSubscriptionStatus(subId, nextStatus) {
    const sub = state.subscriptions.find((s) => s.id === subId);
    if (!sub || sub.status === nextStatus) return;
    const key = `sub-status:${subId}`;
    if (state.busyKeys.has(key)) return;
    state.busyKeys.add(key);
    renderSubscriptionsTable();

    try {
      let affectedUsers = 0;
      if (state.mode === "demo") {
        sub.status = nextStatus;
        sub.updatedAt = new Date().toISOString();
        affectedUsers = (sub.assignedUserIds || []).length;
        for (const acc of state.accounts) {
          if ((acc.subscriptionIds || []).includes(subId)) {
            acc.syncVersion = (acc.syncVersion || 1) + 1;
          }
        }
        pushDemoAudit("admin.subscription_updated", "subscription", sub.id, {
          name: sub.name,
          status: nextStatus,
          changedFields: ["status"],
          affectedUsers
        });
      } else {
        const res = await apiRequest(`/api/v1/admin/subscriptions/${encodeURIComponent(subId)}`, {
          method: "PATCH",
          body: { status: nextStatus }
        });
        if (res?.subscription) {
          const idx = state.subscriptions.findIndex((s) => s.id === subId);
          if (idx >= 0) state.subscriptions[idx] = res.subscription;
          syncLocalAccountBindingsFromSub(res.subscription);
        }
        affectedUsers = Number(res?.affectedUsers || 0);
      }
      state.busyKeys.delete(key);
      renderAll();
      const label = nextStatus === "active" ? "启用" : "停用";
      notify(
        affectedUsers > 0
          ? `订阅「${sub.name}」已${label}，${affectedUsers} 位用户将自动同步`
          : `订阅「${sub.name}」已${label}`
      );
    } catch (err) {
      state.busyKeys.delete(key);
      renderSubscriptionsTable();
      if (err.status !== 401) notify(err.message || "更新订阅状态失败");
    }
  }

  async function refreshSubscription(sub) {
    const key = `sub-refresh:${sub.id}`;
    if (state.busyKeys.has(key)) return;
    state.busyKeys.add(key);
    renderSubscriptionsTable();
    try {
      let affectedUsers = 0;
      if (state.mode === "demo") {
        sub.lastFetchedAt = new Date().toISOString();
        sub.updatedAt = sub.lastFetchedAt;
        affectedUsers = (sub.assignedUserIds || []).length;
        pushDemoAudit("admin.subscription_refreshed", "subscription", sub.id, {
          name: sub.name,
          proxyCount: sub.proxyCount,
          affectedUsers
        });
      } else {
        const res = await apiRequest(`/api/v1/admin/subscriptions/${encodeURIComponent(sub.id)}/refresh`, {
          method: "POST"
        });
        if (res?.subscription) {
          const idx = state.subscriptions.findIndex((s) => s.id === sub.id);
          if (idx >= 0) state.subscriptions[idx] = res.subscription;
        }
        affectedUsers = Number(res?.affectedUsers || 0);
      }
      state.subNodesCache.delete(sub.id);
      state.subProbeResults.delete(sub.id);
      state.busyKeys.delete(key);
      renderAll();
      notify(
        affectedUsers > 0
          ? `已拉取更新「${sub.name}」，${affectedUsers} 位用户将自动同步`
          : `已拉取更新「${sub.name}」`
      );
    } catch (err) {
      state.busyKeys.delete(key);
      renderSubscriptionsTable();
      if (err.status !== 401) notify(err.message || "拉取远程订阅失败");
    }
  }

  async function deleteSubscription(sub) {
    if (state.mode === "demo") {
      demoStore.subscriptions = (demoStore.subscriptions || []).filter((s) => s.id !== sub.id);
      state.subscriptions = demoStore.subscriptions;
      for (const acc of demoStore.accounts) {
        if ((acc.subscriptionIds || []).includes(sub.id)) {
          acc.subscriptionIds = acc.subscriptionIds.filter((id) => id !== sub.id);
          acc.syncVersion = (acc.syncVersion || 1) + 1;
        }
      }
      pushDemoAudit("admin.subscription_deleted", "subscription", sub.id, { name: sub.name });
    } else {
      await apiRequest(`/api/v1/admin/subscriptions/${encodeURIComponent(sub.id)}`, { method: "DELETE" });
      state.subscriptions = state.subscriptions.filter((s) => s.id !== sub.id);
      for (const acc of state.accounts) {
        if ((acc.subscriptionIds || []).includes(sub.id)) {
          acc.subscriptionIds = acc.subscriptionIds.filter((id) => id !== sub.id);
        }
      }
    }
    state.subNodesCache.delete(sub.id);
    state.subProbeResults.delete(sub.id);
    renderAll();
    notify(`已删除订阅「${sub.name}」`);
  }

  // ================================================================
  // Dialog 3.6: Subscription Proxy Nodes & Latency Probe
  // ================================================================
  const subNodesDialog = document.getElementById("sub-nodes-dialog");
  const subNodesTitleEl = document.getElementById("sub-nodes-dialog-title");
  const subNodesSourceBadgeEl = document.getElementById("sub-nodes-source-badge");
  const subNodesCountBadgeEl = document.getElementById("sub-nodes-count-badge");
  const subNodesBestBadgeEl = document.getElementById("sub-nodes-best-badge");
  const subNodesSummaryMetaEl = document.getElementById("sub-nodes-summary-meta");
  const subNodesProgressTrackEl = document.getElementById("sub-nodes-progress-track");
  const subNodesProgressFillEl = document.getElementById("sub-nodes-progress-fill");
  const subNodesProbeAllBtn = document.getElementById("sub-nodes-probe-all-btn");
  const subNodesSearchInput = document.getElementById("sub-nodes-search");
  const subNodesFilterSeg = document.getElementById("sub-nodes-filter-seg");
  const subNodesSortSeg = document.getElementById("sub-nodes-sort-seg");
  const subNodesListEl = document.getElementById("sub-nodes-list");

  const SUB_NODE_UDP_PROTOCOLS = new Set(["hysteria", "hysteria2", "hy2", "tuic", "wireguard", "wg"]);

  function parseDemoSubscriptionProxies(rawYaml) {
    const text = String(rawYaml || "").replace(/\r\n/g, "\n");
    const lines = text.split("\n");
    const items = [];
    let inProxies = false;
    let current = null;
    const flush = () => {
      if (current && (current.name || current.server)) {
        const typeLower = (current.type || "").toLowerCase();
        if (typeLower !== "direct" && typeLower !== "reject") {
          const udpOnly = SUB_NODE_UDP_PROTOCOLS.has(typeLower) || current.network === "udp";
          const port = Number.isInteger(current.port) ? current.port : null;
          const server = current.server || "";
          const probeable = !udpOnly && Boolean(server) && port !== null;
          items.push({
            index: items.length,
            name: current.name || server || `节点 #${items.length + 1}`,
            type: typeLower || "unknown",
            protocol: (typeLower || "PROXY").toUpperCase(),
            server,
            port,
            target: server && port !== null ? `${server}:${port}` : server || null,
            udpOnly,
            probeable,
            skipReason: udpOnly
              ? "UDP 协议暂不支持控制面 TCP 测速"
              : probeable
                ? null
                : "未配置有效的服务器地址或端口"
          });
        }
      }
      current = null;
    };
    for (const rawLine of lines) {
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      if (!rawLine.startsWith(" ") && !rawLine.startsWith("\t") && !trimmed.startsWith("-")) {
        flush();
        inProxies = /^proxies\s*:/i.test(trimmed);
        continue;
      }
      if (!inProxies) continue;
      if (/^-\s*\{.*\}$/.test(trimmed)) {
        flush();
        const inner = trimmed.slice(trimmed.indexOf("{") + 1, trimmed.lastIndexOf("}"));
        const draft = { name: "", type: "", server: "", port: null, network: "" };
        for (const pair of inner.split(",")) {
          const idx = pair.indexOf(":");
          if (idx <= 0) continue;
          const k = pair.slice(0, idx).trim().toLowerCase().replace(/^["']|["']$/g, "");
          const v = pair.slice(idx + 1).trim().replace(/^["']|["']$/g, "");
          if (k === "name") draft.name = v;
          else if (k === "type") draft.type = v.toLowerCase();
          else if (k === "server") draft.server = v;
          else if (k === "port" && /^\d+$/.test(v)) draft.port = Number(v);
          else if (k === "network") draft.network = v.toLowerCase();
        }
        current = draft;
        flush();
        continue;
      }
      if (/^-\s+/.test(trimmed)) {
        flush();
        current = { name: "", type: "", server: "", port: null, network: "" };
        const body = trimmed.replace(/^-\s+/, "");
        const idx = body.indexOf(":");
        if (idx > 0) {
          const k = body.slice(0, idx).trim().toLowerCase();
          const v = body.slice(idx + 1).trim().replace(/^["']|["']$/g, "");
          if (k === "name") current.name = v;
        }
        continue;
      }
      if (current) {
        const idx = trimmed.indexOf(":");
        if (idx > 0) {
          const k = trimmed.slice(0, idx).trim().toLowerCase();
          const v = trimmed.slice(idx + 1).trim().replace(/^["']|["']$/g, "");
          if (k === "name" && !current.name) current.name = v;
          else if (k === "type" && !current.type) current.type = v.toLowerCase();
          else if (k === "server" && !current.server) current.server = v;
          else if (k === "port" && current.port === null && /^\d+$/.test(v)) current.port = Number(v);
          else if (k === "network" && !current.network) current.network = v.toLowerCase();
        }
      }
    }
    flush();
    return items;
  }

  function summarizeSubscriptionProbeState(subId) {
    const resultMap = state.subProbeResults.get(subId);
    if (!resultMap || resultMap.size === 0) return null;
    let okCount = 0;
    let timeoutCount = 0;
    let bestMs = null;
    for (const r of resultMap.values()) {
      if (r.skipped) continue;
      if (r.ok && r.latencyMs != null && r.latencyMs >= 0) {
        okCount += 1;
        if (bestMs === null || r.latencyMs < bestMs) {
          bestMs = r.latencyMs;
        }
      } else if (r.latencyMs === -1) {
        timeoutCount += 1;
      }
    }
    const testedCount = okCount + timeoutCount;
    if (testedCount === 0) return null;
    if (bestMs !== null) {
      const cls = bestMs <= 1000 ? "" : "is-warn";
      return {
        text: `最快 ${bestMs} ms · ${okCount}/${testedCount} 可用`,
        cls,
        title: `本次会话已测试 ${testedCount} 个节点：${okCount} 个可用，${timeoutCount} 个超时，最低延迟 ${bestMs} ms。点击查看详情`
      };
    }
    return {
      text: `0/${testedCount} 可用`,
      cls: "is-bad",
      title: `本次会话已测试 ${testedCount} 个节点，全部超时。点击查看详情`
    };
  }

  function getActiveSubNodesEntry(subId) {
    return state.subNodesCache.get(subId) || null;
  }

  function getFilteredSubNodes(subId) {
    const entry = getActiveSubNodesEntry(subId);
    if (!entry) return [];
    const results = state.subProbeResults.get(subId) || new Map();
    const q = state.subNodesDialogSearch.trim().toLowerCase();
    const filter = state.subNodesDialogFilter;

    let list = entry.nodes.filter((n) => {
      if (q) {
        const hay = `${n.name} ${n.protocol} ${n.type} ${n.target || n.server || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      const res = results.get(n.index);
      if (filter === "ok") {
        return Boolean(res && res.ok && res.latencyMs != null && res.latencyMs >= 0);
      }
      if (filter === "timeout") {
        return Boolean(res && !res.skipped && !res.ok);
      }
      if (filter === "untested") {
        return n.probeable && !res;
      }
      return true;
    });

    if (state.subNodesDialogSort === "latency") {
      list = [...list].sort((a, b) => {
        const ra = results.get(a.index);
        const rb = results.get(b.index);
        const rank = (node, r) => {
          if (r && r.ok && r.latencyMs != null && r.latencyMs >= 0) return r.latencyMs;
          if (!node.probeable) return 900_000;
          if (r && !r.ok) return 800_000;
          return 700_000;
        };
        const diff = rank(a, ra) - rank(b, rb);
        return diff !== 0 ? diff : a.index - b.index;
      });
    }
    return list;
  }

  function renderSubNodeLatencyButtonHTML(subId, node) {
    const probing = state.busyKeys.has(`sub-node-probe:${subId}:${node.index}`);
    if (probing) {
      return `
        <button type="button" class="ms-badge ms-badge-btn is-probing mono" data-probe-sub-node="${node.index}" disabled aria-busy="true" title="正在测试节点延迟…">
          <span class="lg-spinner lg-spinner-sm" aria-hidden="true"></span>
          <span>测速中</span>
        </button>
      `;
    }
    if (!node.probeable) {
      const label = node.udpOnly ? "仅 UDP" : "不可测";
      const tip = node.skipReason || "该节点不支持控制面 TCP 测速";
      return `<span class="ms-badge muted mono" title="${escapeHtml(tip)}">${escapeHtml(label)}</span>`;
    }
    const results = state.subProbeResults.get(subId);
    const res = results ? results.get(node.index) : null;
    if (!res) {
      return `
        <button type="button" class="ms-badge ms-badge-btn muted mono" data-probe-sub-node="${node.index}" title="点击发起控制面 TCP 测速">
          <span>未测试</span>
          ${PROBE_ICON_SVG}
        </button>
      `;
    }
    const badge = getLatencyBadge({ latencyMs: res.latencyMs }, { preferLatency: true });
    const timePart = res.probedAt ? formatLocalDateTime(res.probedAt) : "";
    const tip = res.ok && res.latencyMs != null
      ? `最近测速：${res.latencyMs} ms · TCP ${res.target || node.target || ""}${timePart ? `\n时间：${timePart}` : ""}\n点击重新测试`
      : `最近测速：${res.error || "连接超时"} · TCP ${res.target || node.target || ""}${timePart ? `\n时间：${timePart}` : ""}\n点击重新测试`;
    return `
      <button type="button" class="ms-badge ms-badge-btn ${badge.cls} mono" data-probe-sub-node="${node.index}" title="${escapeHtml(tip)}">
        <span>${escapeHtml(badge.text)}</span>
        ${PROBE_ICON_SVG}
      </button>
    `;
  }

  function updateSubNodesDialogSummary(subId, progress) {
    const entry = getActiveSubNodesEntry(subId);
    if (!entry) return;
    const results = state.subProbeResults.get(subId) || new Map();
    let okCount = 0;
    let timeoutCount = 0;
    let bestMs = null;
    let bestName = "";

    for (const node of entry.nodes) {
      const r = results.get(node.index);
      if (!r || r.skipped) continue;
      if (r.ok && r.latencyMs != null && r.latencyMs >= 0) {
        okCount += 1;
        if (bestMs === null || r.latencyMs < bestMs) {
          bestMs = r.latencyMs;
          bestName = node.name;
        }
      } else if (!r.ok) {
        timeoutCount += 1;
      }
    }

    const testedCount = okCount + timeoutCount;
    const isProbingAll = state.busyKeys.has(`sub-probe-all:${subId}`);

    if (subNodesBestBadgeEl) {
      if (isProbingAll && bestMs === null) {
        subNodesBestBadgeEl.className = "ms-badge is-probing mono";
        subNodesBestBadgeEl.innerHTML = '<span class="lg-spinner lg-spinner-sm" aria-hidden="true"></span><span>测速中…</span>';
      } else if (bestMs !== null) {
        const badge = getLatencyBadge({ latencyMs: bestMs }, { preferLatency: true });
        subNodesBestBadgeEl.className = `ms-badge ${badge.cls} mono`;
        subNodesBestBadgeEl.textContent = `最快 ${bestMs} ms`;
      } else if (testedCount > 0) {
        subNodesBestBadgeEl.className = "ms-badge red mono";
        subNodesBestBadgeEl.textContent = "全部超时";
      } else {
        subNodesBestBadgeEl.className = "ms-badge muted mono";
        subNodesBestBadgeEl.textContent = "未测试";
      }
    }

    if (subNodesSummaryMetaEl) {
      const baseParts = [`共 ${entry.nodes.length} 个节点`, `可测 ${entry.probeableCount}`];
      if (entry.udpOnlyCount > 0) {
        baseParts.push(`仅 UDP ${entry.udpOnlyCount}`);
      }
      if (isProbingAll && progress) {
        baseParts.push(`正在测速 ${progress.done} / ${progress.total}`);
      }
      if (testedCount > 0) {
        baseParts.push(`可用 ${okCount}`);
        if (timeoutCount > 0) baseParts.push(`超时 ${timeoutCount}`);
        if (bestName) baseParts.push(`最优：${bestName}`);
      } else if (!isProbingAll) {
        baseParts.push("点击单节点延迟徽章或右侧按钮开始测速");
      }
      subNodesSummaryMetaEl.textContent = baseParts.join(" · ");
    }

    if (subNodesProgressTrackEl && subNodesProgressFillEl) {
      if (isProbingAll && progress && progress.total > 0) {
        subNodesProgressTrackEl.hidden = false;
        const pct = Math.min(100, Math.round((progress.done / progress.total) * 100));
        subNodesProgressFillEl.style.width = `${pct}%`;
      } else {
        subNodesProgressTrackEl.hidden = true;
        subNodesProgressFillEl.style.width = "0%";
      }
    }

    if (subNodesProbeAllBtn) {
      if (isProbingAll) {
        subNodesProbeAllBtn.disabled = false;
        subNodesProbeAllBtn.dataset.variant = "ghost";
        subNodesProbeAllBtn.innerHTML = '<span class="lg-spinner lg-spinner-sm" aria-hidden="true"></span><span>停止测速</span>';
      } else {
        subNodesProbeAllBtn.disabled = entry.probeableCount === 0;
        subNodesProbeAllBtn.dataset.variant = "filled";
        subNodesProbeAllBtn.innerHTML = "<span>测试全部延迟</span>";
      }
    }
  }

  function renderSubNodesList(subId) {
    if (!subNodesListEl) return;
    const entry = getActiveSubNodesEntry(subId);
    if (!entry) {
      subNodesListEl.innerHTML = '<div class="empty-state">正在加载订阅节点…</div>';
      return;
    }
    if (entry.nodes.length === 0) {
      subNodesListEl.innerHTML = '<div class="empty-state">该订阅未解析到代理节点（可能仅包含远程 proxy-providers）</div>';
      return;
    }
    const rows = getFilteredSubNodes(subId);
    if (rows.length === 0) {
      subNodesListEl.innerHTML = '<div class="empty-state">没有匹配的节点</div>';
      return;
    }
    subNodesListEl.innerHTML = rows.map((node) => `
      <div class="sub-node-row" data-sub-node-index="${node.index}" role="row">
        <div class="sub-node-name-cell" role="cell" title="${escapeHtml(node.name)}">
          <span class="sub-node-idx mono">${node.index + 1}</span>
          <span class="sub-node-name">${escapeHtml(node.name)}</span>
        </div>
        <div class="sub-node-proto-cell" role="cell">
          <span class="proto-chip mono">${escapeHtml(node.protocol)}</span>
        </div>
        <div class="sub-node-target-cell mono" role="cell" title="${escapeHtml(node.target || "—")}">
          ${escapeHtml(node.target || "—")}
        </div>
        <div class="sub-node-latency-cell" role="cell">
          ${renderSubNodeLatencyButtonHTML(subId, node)}
        </div>
      </div>
    `).join("");
  }

  function updateSubNodeLatencyCells(subId, indices) {
    if (!subNodesDialog?.open || subNodesDialog.dataset.subId !== subId) return;
    const entry = getActiveSubNodesEntry(subId);
    if (!entry) return;
    if (state.subNodesDialogSort === "latency" || state.subNodesDialogFilter !== "all") {
      renderSubNodesList(subId);
      return;
    }
    for (const idx of indices) {
      const node = entry.nodes[idx];
      if (!node) continue;
      const row = subNodesListEl?.querySelector(`.sub-node-row[data-sub-node-index="${idx}"]`);
      const cell = row?.querySelector(".sub-node-latency-cell");
      if (cell) {
        cell.innerHTML = renderSubNodeLatencyButtonHTML(subId, node);
      }
    }
  }

  async function loadSubscriptionNodes(sub) {
    const cached = state.subNodesCache.get(sub.id);
    if (cached && cached.contentHash === (sub.contentHash || "")) {
      return cached;
    }

    let entry;
    if (state.mode === "demo") {
      const nodes = parseDemoSubscriptionProxies(sub.rawYaml || "");
      entry = {
        contentHash: sub.contentHash || "",
        nodes,
        totalParsed: nodes.length,
        probeableCount: nodes.filter((n) => n.probeable).length,
        udpOnlyCount: nodes.filter((n) => n.udpOnly).length,
        maxBatchSize: 10
      };
    } else {
      const res = await apiRequest(`/api/v1/admin/subscriptions/${encodeURIComponent(sub.id)}/nodes`);
      const nodes = Array.isArray(res?.nodes) ? res.nodes : [];
      entry = {
        contentHash: sub.contentHash || "",
        nodes,
        totalParsed: Number(res?.totalParsed ?? nodes.length),
        probeableCount: Number(res?.probeableCount ?? nodes.filter((n) => n.probeable).length),
        udpOnlyCount: Number(res?.udpOnlyCount ?? nodes.filter((n) => n.udpOnly).length),
        maxBatchSize: Math.max(1, Math.min(10, Number(res?.maxBatchSize ?? 10)))
      };
    }

    state.subNodesCache.set(sub.id, entry);
    return entry;
  }

  async function probeSubNodesBatch(subId, indices, peerIndexGroupsByTarget) {
    const entry = getActiveSubNodesEntry(subId);
    if (!entry || indices.length === 0) return [];

    const touchedIndices = [];
    for (const idx of indices) {
      const node = entry.nodes[idx];
      if (!node) continue;
      const group = peerIndexGroupsByTarget && node.target
        ? (peerIndexGroupsByTarget.get(node.target.toLowerCase()) || [idx])
        : [idx];
      for (const memberIdx of group) {
        state.busyKeys.add(`sub-node-probe:${subId}:${memberIdx}`);
        touchedIndices.push(memberIdx);
      }
    }
    updateSubNodeLatencyCells(subId, touchedIndices);

    try {
      let results;
      if (state.mode === "demo") {
        await new Promise((resolve) => setTimeout(resolve, 220 + Math.floor(Math.random() * 220)));
        const nowIso = new Date().toISOString();
        results = indices.map((idx) => {
          const node = entry.nodes[idx];
          if (!node || !node.probeable) {
            return {
              index: idx,
              name: node?.name || "",
              ok: false,
              skipped: true,
              latencyMs: null,
              target: node?.target || null,
              protocol: node?.protocol || "PROXY",
              method: "tcp",
              error: node?.skipReason || "不支持 TCP 测速",
              probedAt: nowIso
            };
          }
          const ms = 38 + ((idx * 37) % 180) + Math.floor(Math.random() * 25);
          return {
            index: idx,
            name: node.name,
            ok: true,
            skipped: false,
            latencyMs: ms,
            target: node.target,
            protocol: node.protocol,
            method: "tcp",
            error: null,
            probedAt: nowIso
          };
        });
      } else {
        const res = await apiRequest(`/api/v1/admin/subscriptions/${encodeURIComponent(subId)}/probe`, {
          method: "POST",
          body: { indices }
        });
        results = Array.isArray(res?.results) ? res.results : [];
      }

      let map = state.subProbeResults.get(subId);
      if (!map) {
        map = new Map();
        state.subProbeResults.set(subId, map);
      }

      for (const r of results) {
        map.set(r.index, r);
        const node = entry.nodes[r.index];
        if (peerIndexGroupsByTarget && node?.target) {
          const peers = peerIndexGroupsByTarget.get(node.target.toLowerCase()) || [];
          for (const peerIdx of peers) {
            if (peerIdx === r.index) continue;
            const peerNode = entry.nodes[peerIdx];
            if (!peerNode || !peerNode.probeable) continue;
            map.set(peerIdx, {
              ...r,
              index: peerIdx,
              name: peerNode.name,
              protocol: peerNode.protocol
            });
          }
        }
      }
      return results;
    } finally {
      for (const memberIdx of touchedIndices) {
        state.busyKeys.delete(`sub-node-probe:${subId}:${memberIdx}`);
      }
      updateSubNodeLatencyCells(subId, touchedIndices);
    }
  }

  async function probeSingleSubNode(subId, index) {
    if (state.busyKeys.has(`sub-node-probe:${subId}:${index}`)) return;
    try {
      await probeSubNodesBatch(subId, [index], null);
      if (subNodesDialog?.open && subNodesDialog.dataset.subId === subId) {
        updateSubNodesDialogSummary(subId, null);
      }
      renderSubscriptionsTable();
    } catch (err) {
      if (err?.status !== 401 && subNodesSummaryMetaEl && subNodesDialog?.open && subNodesDialog.dataset.subId === subId) {
        subNodesSummaryMetaEl.textContent = err?.message || "测试节点延迟失败";
      }
    }
  }

  async function toggleProbeAllSubNodes(subId) {
    const busyKey = `sub-probe-all:${subId}`;
    if (state.busyKeys.has(busyKey)) {
      state.subNodesProbeRunId += 1;
      state.busyKeys.delete(busyKey);
      updateSubNodesDialogSummary(subId, null);
      return;
    }

    const entry = getActiveSubNodesEntry(subId);
    if (!entry) return;
    const probeableNodes = entry.nodes.filter((n) => n.probeable);
    if (probeableNodes.length === 0) return;

    // Group probeable nodes by target host:port to avoid redundant probes.
    const groupsByTarget = new Map();
    const representativeIndices = [];
    for (const node of probeableNodes) {
      const targetKey = (node.target || `${node.server}:${node.port}`).toLowerCase();
      let group = groupsByTarget.get(targetKey);
      if (!group) {
        group = [];
        groupsByTarget.set(targetKey, group);
        representativeIndices.push(node.index);
      }
      group.push(node.index);
    }

    const batchSize = Math.min(8, entry.maxBatchSize || 8);
    const batches = [];
    for (let i = 0; i < representativeIndices.length; i += batchSize) {
      batches.push(representativeIndices.slice(i, i + batchSize));
    }

    const runId = ++state.subNodesProbeRunId;
    state.busyKeys.add(busyKey);
    let doneNodes = 0;
    const totalNodes = probeableNodes.length;
    updateSubNodesDialogSummary(subId, { done: 0, total: totalNodes });

    const CONCURRENCY = 2;
    let cursor = 0;

    async function runWorker() {
      while (cursor < batches.length) {
        if (state.subNodesProbeRunId !== runId) break;
        const batch = batches[cursor++];
        if (!batch) continue;
        try {
          await probeSubNodesBatch(subId, batch, groupsByTarget);
        } catch (err) {
          if (err?.status === 401) {
            state.subNodesProbeRunId += 1;
            break;
          }
        }
        let batchCovered = 0;
        for (const repIdx of batch) {
          const node = entry.nodes[repIdx];
          const targetKey = node?.target ? node.target.toLowerCase() : "";
          batchCovered += targetKey ? (groupsByTarget.get(targetKey)?.length || 1) : 1;
        }
        doneNodes = Math.min(totalNodes, doneNodes + batchCovered);
        if (subNodesDialog?.open && subNodesDialog.dataset.subId === subId) {
          updateSubNodesDialogSummary(subId, { done: doneNodes, total: totalNodes });
        }
      }
    }

    try {
      await Promise.all(
        Array.from({ length: Math.min(CONCURRENCY, batches.length) }, () => runWorker())
      );
    } finally {
      if (state.subNodesProbeRunId === runId) {
        state.busyKeys.delete(busyKey);
      }
      if (subNodesDialog?.open && subNodesDialog.dataset.subId === subId) {
        updateSubNodesDialogSummary(subId, null);
        renderSubNodesList(subId);
      }
      renderSubscriptionsTable();
    }
  }

  async function openSubscriptionNodesDialog(subId) {
    if (!subNodesDialog) return;
    const sub = state.subscriptions.find((s) => s.id === subId);
    if (!sub) return;
    if (subNodesDialog.hasAttribute("data-closing")) {
      subNodesDialog.removeAttribute("data-closing");
      if (subNodesDialog.open) subNodesDialog.close();
    }

    // Cancel any previous subscription probe loop if switching subscriptions.
    if (subNodesDialog.dataset.subId && subNodesDialog.dataset.subId !== sub.id) {
      state.subNodesProbeRunId += 1;
      state.busyKeys.delete(`sub-probe-all:${subNodesDialog.dataset.subId}`);
    }

    subNodesDialog.dataset.subId = sub.id;
    state.subNodesDialogFilter = "all";
    state.subNodesDialogSort = "default";
    state.subNodesDialogSearch = "";
    if (subNodesSearchInput) subNodesSearchInput.value = "";
    subNodesFilterSeg?.querySelectorAll("[data-sub-node-filter]").forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.dataset.subNodeFilter === "all"));
    });
    subNodesSortSeg?.querySelectorAll("[data-sub-node-sort]").forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.dataset.subNodeSort === "default"));
    });

    if (subNodesTitleEl) subNodesTitleEl.textContent = sub.name || sub.id;
    if (subNodesSourceBadgeEl) {
      subNodesSourceBadgeEl.className = `sub-source-badge ${sub.sourceType || "upload"}`;
      subNodesSourceBadgeEl.textContent = SUB_SOURCE_LABELS[sub.sourceType] || sub.sourceType || "上传文件";
    }
    if (subNodesCountBadgeEl) subNodesCountBadgeEl.textContent = `${Number(sub.proxyCount || 0)} 节点`;
    if (subNodesBestBadgeEl) {
      subNodesBestBadgeEl.className = "ms-badge muted mono";
      subNodesBestBadgeEl.textContent = "加载中";
    }
    if (subNodesSummaryMetaEl) subNodesSummaryMetaEl.textContent = "正在读取订阅节点列表…";
    if (subNodesProgressTrackEl) subNodesProgressTrackEl.hidden = true;
    if (subNodesProbeAllBtn) {
      subNodesProbeAllBtn.disabled = true;
      subNodesProbeAllBtn.dataset.variant = "filled";
      subNodesProbeAllBtn.innerHTML = "<span>测试全部延迟</span>";
    }
    if (subNodesListEl) subNodesListEl.innerHTML = '<div class="empty-state">正在解析订阅节点…</div>';

    if (!subNodesDialog.open) subNodesDialog.showModal();

    try {
      const entry = await loadSubscriptionNodes(sub);
      if (!subNodesDialog.open || subNodesDialog.dataset.subId !== sub.id) return;
      if (subNodesCountBadgeEl) subNodesCountBadgeEl.textContent = `${entry.nodes.length} 节点`;
      updateSubNodesDialogSummary(sub.id, null);
      renderSubNodesList(sub.id);
    } catch (err) {
      if (!subNodesDialog.open || subNodesDialog.dataset.subId !== sub.id) return;
      if (subNodesSummaryMetaEl) subNodesSummaryMetaEl.textContent = err?.message || "读取订阅节点失败";
      if (subNodesListEl) subNodesListEl.innerHTML = `<div class="empty-state">${escapeHtml(err?.message || "读取订阅节点失败")}</div>`;
    }
  }

  subNodesProbeAllBtn?.addEventListener("click", () => {
    const subId = subNodesDialog?.dataset.subId;
    if (subId) toggleProbeAllSubNodes(subId);
  });

  subNodesSearchInput?.addEventListener("input", debounce(() => {
    state.subNodesDialogSearch = subNodesSearchInput.value || "";
    const subId = subNodesDialog?.dataset.subId;
    if (subId) renderSubNodesList(subId);
  }, 150));

  subNodesFilterSeg?.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-sub-node-filter]");
    if (!btn) return;
    state.subNodesDialogFilter = btn.dataset.subNodeFilter || "all";
    subNodesFilterSeg.querySelectorAll("[data-sub-node-filter]").forEach((b) => {
      b.setAttribute("aria-pressed", String(b === btn));
    });
    const subId = subNodesDialog?.dataset.subId;
    if (subId) renderSubNodesList(subId);
  });

  subNodesSortSeg?.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-sub-node-sort]");
    if (!btn) return;
    state.subNodesDialogSort = btn.dataset.subNodeSort || "default";
    subNodesSortSeg.querySelectorAll("[data-sub-node-sort]").forEach((b) => {
      b.setAttribute("aria-pressed", String(b === btn));
    });
    const subId = subNodesDialog?.dataset.subId;
    if (subId) renderSubNodesList(subId);
  });

  subNodesListEl?.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-probe-sub-node]");
    if (!btn) return;
    const subId = subNodesDialog?.dataset.subId;
    const idx = Number(btn.dataset.probeSubNode);
    if (subId && Number.isInteger(idx)) {
      probeSingleSubNode(subId, idx);
    }
  });

  subNodesDialog?.addEventListener("close", () => {
    const subId = subNodesDialog.dataset.subId;
    if (subId) {
      state.subNodesProbeRunId += 1;
      state.busyKeys.delete(`sub-probe-all:${subId}`);
    }
    delete subNodesDialog.dataset.subId;
  });

  const PROBE_ICON_SVG = '<svg class="ms-probe-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13.5 8a5.5 5.5 0 1 1-1.4-3.7"/><path d="M13.5 2.5v2.7h-2.7"/></svg>';

  function getFilteredNodes() {
    const q = state.nodeSearchQuery.trim().toLowerCase();
    return state.nodes.filter((n) => {
      if (!q) return true;
      return (n.name || "").toLowerCase().includes(q) ||
        (n.id || "").toLowerCase().includes(q) ||
        (n.serverLabel || "").toLowerCase().includes(q) ||
        (n.regionCode || "").toLowerCase().includes(q) ||
        (n.exitIP || "").toLowerCase().includes(q) ||
        (n.endpointHost || "").toLowerCase().includes(q);
    });
  }

  function buildNodeLatencyTooltip(node) {
    const meta = state.nodeProbeMeta.get(node.id);
    if (meta) {
      const targetPart = meta.target
        ? `TCP ${meta.target}${meta.protocol ? ` (${meta.protocol})` : ""}`
        : "未配置可探测地址";
      const timePart = meta.probedAt ? formatLocalDateTime(meta.probedAt) : "";
      if (meta.ok && meta.latencyMs != null) {
        return `最近测速：${meta.latencyMs} ms · ${targetPart}${timePart ? `\n时间：${timePart}` : ""}\n点击重新测试延迟`;
      }
      return `最近测速：${meta.error || "连接超时"} · ${targetPart}${timePart ? `\n时间：${timePart}` : ""}\n点击重新测试延迟`;
    }
    if (node.latencyMs == null) {
      return "尚未测试延迟，点击立即测试";
    }
    if (node.latencyMs < 0) {
      return "上次测速超时，点击重新测试";
    }
    return `参考延迟 ${Math.round(Number(node.latencyMs))} ms，点击重新测试`;
  }

  function renderNodeLatencyButtonHTML(node) {
    const probing = state.busyKeys.has(`node-probe:${node.id}`);
    if (probing) {
      return `
        <button type="button" class="ms-badge ms-badge-btn is-probing mono" data-probe-node="${escapeHtml(node.id)}" disabled aria-busy="true" aria-label="正在测试 ${escapeHtml(node.name)} 延迟" title="正在测试节点连通延迟…">
          <span class="lg-spinner lg-spinner-sm" aria-hidden="true"></span>
          <span>测速中</span>
        </button>
      `;
    }
    const badge = getLatencyBadge(node, { preferLatency: true });
    const tip = buildNodeLatencyTooltip(node);
    return `
      <button type="button" class="ms-badge ms-badge-btn ${badge.cls} mono" data-probe-node="${escapeHtml(node.id)}" aria-label="测试 ${escapeHtml(node.name)} 延迟，当前 ${escapeHtml(badge.text)}" title="${escapeHtml(tip)}">
        <span>${escapeHtml(badge.text)}</span>
        ${PROBE_ICON_SVG}
      </button>
    `;
  }

  function updateNodeLatencyCell(nodeId) {
    const node = state.nodes.find((n) => n.id === nodeId);
    if (!node) return;
    const container = document.getElementById("nodes-list");
    const rowEl = container
      ? Array.from(container.querySelectorAll(".node-row")).find((el) => el.dataset.nodeId === nodeId)
      : null;

    if (rowEl) {
      const cell = rowEl.querySelector(".node-latency-cell");
      if (cell) {
        cell.innerHTML = renderNodeLatencyButtonHTML(node);
        const btn = cell.querySelector("[data-probe-node]");
        if (btn) {
          btn.addEventListener("click", () => probeSingleNode(node.id));
        }
      }

      const menuProbeBtn = rowEl.querySelector("[data-menu-probe-node]");
      if (menuProbeBtn) {
        const probing = state.busyKeys.has(`node-probe:${node.id}`);
        menuProbeBtn.disabled = probing;
        const labelEl = menuProbeBtn.querySelector(".lg-menu-item-left");
        if (labelEl) {
          labelEl.textContent = probing ? "测速中…" : "测试延迟";
        }
      }
    }

    if (nodeDetailDialog?.open && nodeDetailDialog.dataset.nodeId === nodeId) {
      renderNodeDetailLatency(node);
    }
  }

  const nodeMembersDialog = document.getElementById("node-members-dialog");
  const memberPicker = document.getElementById("node-member-picker");
  const memberList = document.getElementById("node-member-list");
  const memberError = document.getElementById("node-members-error");
  const addMember = document.getElementById("node-member-add");

  function renderNodeMembers() {
    const nodeId = nodeMembersDialog.dataset.nodeId;
    const node = state.nodes.find((n) => n.id === nodeId);
    if (!node) {
      nodeMembersDialog.close();
      return;
    }
    const members = [];
    const available = [];
    for (const acc of state.accounts) {
      if ((acc.nodeIds || []).includes(nodeId)) members.push(acc);
      else available.push(acc);
    }
    document.getElementById("node-members-title").textContent = `${node.name} · 已分配 ${members.length} 人`;
    const selected = memberPicker.value;
    const busy = nodeMembersDialog.hasAttribute("aria-busy");
    memberPicker.replaceChildren(new Option(available.length ? "选择用户…" : "暂无可添加的用户", ""));
    for (const acc of available) {
      memberPicker.add(new Option([acc.username, acc.email].filter(Boolean).join(" · "), acc.id));
    }
    if (available.some((acc) => acc.id === selected)) memberPicker.value = selected;
    memberPicker.disabled = busy || !available.length;
    addMember.disabled = memberPicker.disabled || !memberPicker.value;
    memberList.innerHTML = members.length ? members.map((acc) => `
      <li>
        <div class="user-text">
          <strong>${escapeHtml(acc.username)}</strong>
          <span class="user-email">${escapeHtml(acc.email)}</span>
        </div>
        <button type="button" class="lg-button" data-variant="ghost" data-size="sm"
          data-remove-member="${escapeHtml(acc.id)}" aria-label="移除 ${escapeHtml(acc.username)} 的节点权限"${busy ? " disabled" : ""}>移除</button>
      </li>`).join("") : '<li class="field-hint">暂无已分配用户</li>';
  }

  async function changeNodeMember(accountId, assigned) {
    const nodeId = nodeMembersDialog.dataset.nodeId;
    if (!accountId || !nodeId || nodeMembersDialog.hasAttribute("aria-busy")) return;
    nodeMembersDialog.setAttribute("aria-busy", "true");
    memberError.textContent = "";
    renderNodeMembers();
    try {
      await handleToggleAccountNode(accountId, nodeId, assigned);
    } catch (err) {
      if (nodeMembersDialog.open && nodeMembersDialog.dataset.nodeId === nodeId && err.status !== 401) {
        memberError.textContent = err.message || "更新节点授权失败";
      }
    } finally {
      nodeMembersDialog.removeAttribute("aria-busy");
      if (nodeMembersDialog.open) {
        renderNodeMembers();
        if (nodeMembersDialog.dataset.nodeId === nodeId) {
          (memberPicker.disabled ? nodeMembersDialog.querySelector("[data-close-dialog]") : memberPicker).focus();
        }
      }
    }
  }

  memberPicker.addEventListener("change", () => { addMember.disabled = !memberPicker.value; });
  document.getElementById("node-member-form").addEventListener("submit", (event) => {
    event.preventDefault();
    changeNodeMember(memberPicker.value, true);
  });
  memberList.addEventListener("click", (event) => {
    const button = event.target.closest("[data-remove-member]");
    if (button) changeNodeMember(button.dataset.removeMember, false);
  });
  document.getElementById("nodes-list").addEventListener("click", (event) => {
    const trigger = event.target.closest("[data-node-members]");
    if (!trigger) return;
    nodeMembersDialog.dataset.nodeId = trigger.dataset.nodeMembers;
    memberError.textContent = "";
    memberPicker.value = "";
    renderNodeMembers();
    nodeMembersDialog.showModal();
  });
  nodeMembersDialog.addEventListener("close", () => {
    const id = nodeMembersDialog.dataset.nodeId;
    delete nodeMembersDialog.dataset.nodeId;
    if (id && state.currentUser && state.activeTab === "nodes") {
      document.querySelector(`[data-node-members="${cssEscape(id)}"]`)?.focus();
    }
  });

  // ================================================================
  // Dialog 2.5: Node Detail Modal & Auto First-Open Latency Probe
  // ================================================================
  const nodeDetailDialog = document.getElementById("node-detail-dialog");
  const nodeDetailFlagEl = document.getElementById("node-detail-flag");
  const nodeDetailTitleEl = document.getElementById("node-detail-title");
  const nodeDetailStatusEl = document.getElementById("node-detail-status");
  const nodeDetailLatencyBadgeEl = document.getElementById("node-detail-latency-badge");
  const nodeDetailLatencyMetaEl = document.getElementById("node-detail-latency-meta");
  const nodeDetailProbeBtn = document.getElementById("node-detail-probe-btn");
  const nodeDetailInfoGridEl = document.getElementById("node-detail-info-grid");
  const nodeDetailTrafficMonthEl = document.getElementById("node-detail-traffic-month");
  const nodeDetailTrafficCardEl = document.getElementById("node-detail-traffic-card");
  const nodeDetailUsersCountEl = document.getElementById("node-detail-users-count");
  const nodeDetailUsersListEl = document.getElementById("node-detail-users-list");
  const nodeDetailEditBtn = document.getElementById("node-detail-edit-btn");
  const nodeDetailDeployBtn = document.getElementById("node-detail-deploy-btn");

  function formatNodeEndpoint(node) {
    const host = node.endpointHost || "";
    if (host && node.endpointPort) {
      return `${host.includes(":") && !host.startsWith("[") ? `[${host}]` : host}:${node.endpointPort}`;
    }
    return host || node.exitIP || "未配置地址";
  }

  function getNodeProtocols(node) {
    if (Array.isArray(node.protocols) && node.protocols.length) {
      return [...node.protocols];
    }
    return [node.hasWireGuard ? "WG" : null, node.hasExtraProxies ? "Proxy" : null].filter(Boolean);
  }

  function renderNodeDetailLatency(node) {
    if (!node || !nodeDetailDialog) return;
    const probing = state.busyKeys.has(`node-probe:${node.id}`);

    if (probing) {
      if (nodeDetailLatencyBadgeEl) {
        nodeDetailLatencyBadgeEl.className = "ms-badge is-probing mono";
        nodeDetailLatencyBadgeEl.innerHTML = '<span class="lg-spinner lg-spinner-sm" aria-hidden="true"></span><span>测速中…</span>';
      }
      if (nodeDetailLatencyMetaEl) {
        nodeDetailLatencyMetaEl.classList.remove("is-error");
        nodeDetailLatencyMetaEl.textContent = "正在从控制面探测节点连通延迟…";
      }
      if (nodeDetailProbeBtn) {
        nodeDetailProbeBtn.disabled = true;
        nodeDetailProbeBtn.dataset.loading = "true";
        nodeDetailProbeBtn.innerHTML = '<span class="lg-spinner lg-spinner-sm" aria-hidden="true"></span><span>测速中…</span>';
      }
      return;
    }

    const badge = getLatencyBadge(node, { preferLatency: true });
    if (nodeDetailLatencyBadgeEl) {
      nodeDetailLatencyBadgeEl.className = `ms-badge ${badge.cls} mono`;
      nodeDetailLatencyBadgeEl.textContent = badge.text;
    }

    const meta = state.nodeProbeMeta.get(node.id);
    if (nodeDetailLatencyMetaEl) {
      if (meta) {
        const parts = [];
        if (meta.target) parts.push(`目标 ${meta.target}`);
        const protoLabel = [
          meta.protocol || "",
          meta.method && !String(meta.protocol || "").toLowerCase().includes(String(meta.method).toLowerCase())
            ? String(meta.method).toUpperCase()
            : ""
        ].filter(Boolean).join(" / ");
        if (protoLabel) parts.push(`方式 ${protoLabel}`);
        if (meta.probedAt) parts.push(`时间 ${formatLocalDateTime(meta.probedAt)}`);

        if (!meta.ok && meta.error) {
          nodeDetailLatencyMetaEl.classList.add("is-error");
          nodeDetailLatencyMetaEl.textContent = [meta.error, ...parts].join(" · ");
        } else {
          nodeDetailLatencyMetaEl.classList.remove("is-error");
          nodeDetailLatencyMetaEl.textContent = parts.join(" · ") || "已完成最近一次测速";
        }
      } else {
        nodeDetailLatencyMetaEl.classList.remove("is-error");
        if (node.latencyMs == null) {
          nodeDetailLatencyMetaEl.textContent = "尚未测试延迟，点击右侧按钮立即发起控制面探测";
        } else if (node.latencyMs < 0) {
          nodeDetailLatencyMetaEl.textContent = "上次测速超时，可点击右侧按钮重新测试";
        } else {
          nodeDetailLatencyMetaEl.textContent = `当前为已保存参考延迟 ${Math.round(Number(node.latencyMs))} ms，可点击右侧按钮实时重测`;
        }
      }
    }

    if (nodeDetailProbeBtn) {
      nodeDetailProbeBtn.disabled = false;
      delete nodeDetailProbeBtn.dataset.loading;
      nodeDetailProbeBtn.innerHTML = "<span>测试延迟</span>";
    }
  }

  function renderNodeDetailDialog(nodeId) {
    if (!nodeDetailDialog) return;
    const node = state.nodes.find((n) => n.id === nodeId);
    if (!node) {
      if (nodeDetailDialog.open) closeDialogSmooth(nodeDetailDialog);
      return;
    }

    if (nodeDetailFlagEl) nodeDetailFlagEl.innerHTML = flagIcon(node.regionCode);
    if (nodeDetailTitleEl) nodeDetailTitleEl.textContent = node.name || node.id;
    if (nodeDetailStatusEl) {
      const statusCls = node.status === "online" ? "green" : node.status === "maintenance" ? "orange" : "red";
      nodeDetailStatusEl.className = `ms-badge ${statusCls}`;
      nodeDetailStatusEl.textContent = NODE_STATUS_LABELS[node.status] || node.status || "未知";
    }

    renderNodeDetailLatency(node);

    const endpointLabel = formatNodeEndpoint(node);
    const protos = getNodeProtocols(node);
    if (node.relay) protos.push("SSH Relay");
    const relayText = node.relay && node.relay.host
      ? `${node.relay.user ? `${node.relay.user}@` : ""}${node.relay.host}:${node.relay.port || 22}`
      : "";
    const hasWg = Boolean(node.hasWireGuard);
    const hasExtra = Boolean(node.hasExtraProxies);

    if (nodeDetailInfoGridEl) {
      nodeDetailInfoGridEl.innerHTML = `
        <div class="node-detail-item">
          <span class="node-detail-item-label">节点 ID</span>
          <span class="node-detail-item-val mono">${escapeHtml(node.id)}</span>
        </div>
        <div class="node-detail-item">
          <span class="node-detail-item-label">服务器标签 / 地区</span>
          <span class="node-detail-item-val">${escapeHtml(node.serverLabel || "—")} · ${escapeHtml(node.regionCode || "—")}</span>
        </div>
        <div class="node-detail-item">
          <span class="node-detail-item-label">连接地址</span>
          <span class="node-detail-item-val mono">${escapeHtml(endpointLabel)}</span>
        </div>
        <div class="node-detail-item">
          <span class="node-detail-item-label">出口 IP</span>
          <span class="node-detail-item-val mono">${escapeHtml(node.exitIP || "—")}</span>
        </div>
        <div class="node-detail-item is-wide">
          <span class="node-detail-item-label">支持协议${relayText ? `（中继 ${escapeHtml(relayText)}）` : ""}</span>
          <div class="node-detail-chips">
            ${protos.length
              ? protos.map((p) => `<span class="proto-chip mono">${escapeHtml(p)}</span>`).join("")
              : '<span class="node-detail-item-val">—</span>'}
          </div>
        </div>
        <div class="node-detail-item is-wide">
          <span class="node-detail-item-label">配置完整度</span>
          <div class="node-detail-chips">
            <span class="node-detail-config-pill ${hasWg ? "is-ready" : ""}">WireGuard · ${hasWg ? "已配置" : "未配置"}</span>
            <span class="node-detail-config-pill ${hasExtra ? "is-ready" : ""}">附加代理 YAML · ${hasExtra ? "已配置" : "未配置"}</span>
          </div>
        </div>
      `;
    }

    const traffic = getNodeTrafficSummary(node);
    const barWidth = traffic.totalBytes > 0 ? Math.max(2, Math.min(100, traffic.usagePercent)) : 0;
    const warningBadgeHTML = traffic.warningLevel === "exceeded"
      ? '<span class="quota-badge exceeded">超额</span>'
      : traffic.warningLevel === "warning"
        ? '<span class="quota-badge warning">预警</span>'
        : '<span class="ms-badge green" style="font-size:var(--type-micro);padding:0 7px;">正常</span>';

    if (nodeDetailTrafficMonthEl) {
      nodeDetailTrafficMonthEl.textContent = traffic.periodMonth;
    }
    if (nodeDetailTrafficCardEl) {
      nodeDetailTrafficCardEl.innerHTML = `
        <div class="node-quota-head">
          <span class="node-quota-figures mono">
            <strong>${escapeHtml(formatBytes(traffic.totalBytes))}</strong>
            <span class="node-quota-sep">/</span>
            <span>${escapeHtml(formatBytes(traffic.monthlyQuotaBytes))}</span>
          </span>
          <span class="node-quota-right">
            ${warningBadgeHTML}
            <span class="node-quota-pct mono">${escapeHtml(formatUsagePercent(traffic.usagePercent))}</span>
          </span>
        </div>
        <div class="node-quota-track" role="progressbar" aria-label="${escapeHtml(node.name)} 本月流量配额" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${Math.min(100, Math.round(traffic.usagePercent))}">
          <span class="node-quota-fill ${traffic.warningLevel}" style="width:${barWidth}%;"></span>
        </div>
        <div class="detail-node-traffic-sub mono">下行 ↓ ${escapeHtml(formatBytes(traffic.rxBytes))} · 上行 ↑ ${escapeHtml(formatBytes(traffic.txBytes))}</div>
      `;
    }

    const users = state.accounts.filter((a) => (a.nodeIds || []).includes(node.id));
    if (nodeDetailUsersCountEl) {
      nodeDetailUsersCountEl.textContent = `${users.length} 人`;
    }
    if (nodeDetailUsersListEl) {
      nodeDetailUsersListEl.innerHTML = users.length
        ? users.map((acc) => `
            <span class="node-detail-user-chip">
              ${renderUserAvatar(acc.avatarId, acc.username, { size: "sm" })}
              <span class="node-detail-user-name">${escapeHtml(acc.username)}</span>
              ${acc.status === "disabled" ? '<span class="role-chip disabled">已停用</span>' : ""}
            </span>
          `).join("")
        : '<div style="font-size:var(--type-meta);color:var(--lg-subtle);padding:4px 0;">暂未分配给任何用户（0 人）</div>';
    }
  }

  function openNodeDetailDialog(nodeId) {
    if (!nodeDetailDialog) return;
    const node = state.nodes.find((n) => n.id === nodeId);
    if (!node) return;
    if (nodeDetailDialog.hasAttribute("data-closing")) {
      nodeDetailDialog.removeAttribute("data-closing");
      if (nodeDetailDialog.open) nodeDetailDialog.close();
    }
    nodeDetailDialog.dataset.nodeId = node.id;
    renderNodeDetailDialog(node.id);
    if (!nodeDetailDialog.open) nodeDetailDialog.showModal();

    if (!state.nodeDetailAutoProbedIds.has(node.id)) {
      state.nodeDetailAutoProbedIds.add(node.id);
      probeSingleNode(node.id, { silent: true });
    }
  }

  nodeDetailProbeBtn?.addEventListener("click", () => {
    const nodeId = nodeDetailDialog?.dataset.nodeId;
    if (nodeId) probeSingleNode(nodeId);
  });

  nodeDetailEditBtn?.addEventListener("click", async () => {
    const nodeId = nodeDetailDialog?.dataset.nodeId;
    const node = state.nodes.find((n) => n.id === nodeId);
    if (!node) return;
    await closeDialogSmooth(nodeDetailDialog);
    openNodeDialog(node);
  });

  nodeDetailDeployBtn?.addEventListener("click", async () => {
    const nodeId = nodeDetailDialog?.dataset.nodeId;
    const node = state.nodes.find((n) => n.id === nodeId);
    if (!node) return;
    await closeDialogSmooth(nodeDetailDialog);
    openDeployDialog(node);
  });

  nodeDetailDialog?.addEventListener("close", () => {
    const id = nodeDetailDialog.dataset.nodeId;
    delete nodeDetailDialog.dataset.nodeId;
    if (id && state.currentUser && state.activeTab === "nodes" && !document.querySelector("dialog[open]")) {
      document.querySelector(`.node-summary[data-node-detail="${cssEscape(id)}"]`)?.focus();
    }
  });

  const nodeList = document.getElementById("nodes-list");
  nodeList.addEventListener("click", (event) => {
    const summary = event.target.closest(".node-summary[data-node-detail]");
    if (summary) {
      openNodeDetailDialog(summary.dataset.nodeDetail);
    }
  });

  function renderNodesTable() {
    const container = document.getElementById("nodes-list");
    const summaryEl = document.getElementById("nodes-summary-text");
    const quotaMetaEl = document.getElementById("nodes-quota-meta");
    const probeAllBtn = document.getElementById("btn-probe-all-nodes");
    const q = state.nodeSearchQuery.trim().toLowerCase();
    const rows = getFilteredNodes();

    if (probeAllBtn && !state.busyKeys.has("node-probe-all")) {
      probeAllBtn.disabled = rows.length === 0;
    }

    if (!state.nodes.length) {
      container.innerHTML = emptyStateCTA(
        "暂无节点",
        "btn-empty-add-node",
        "新增服务器",
        '<button type="button" class="lg-button" data-size="md" id="btn-empty-deploy-node">生成部署脚本</button>'
      );
      container.querySelector("#btn-empty-add-node")?.addEventListener("click", () => openNodeDialog(null));
      container.querySelector("#btn-empty-deploy-node")?.addEventListener("click", () => openDeployDialog(null));
      summaryEl.textContent = "共 0 个节点";
      quotaMetaEl.textContent = "";
      return;
    }

    if (!rows.length) {
      container.innerHTML = `<div class="empty-state">没有匹配的节点</div>`;
    } else {
      container.innerHTML = rows.map((n) => {
        const users = state.accounts.filter((a) => (a.nodeIds || []).includes(n.id));
        const switchBusy = state.busyKeys.has(`node-status:${n.id}`);
        const probing = state.busyKeys.has(`node-probe:${n.id}`);
        const menuId = `node-more-${n.id}`;
        const statusBtn = (st, label) => {
          const loading = state.busyKeys.has(`node-status:${n.id}:${st}`);
          const content = loading
            ? `<span class="lg-spinner lg-spinner-sm" aria-hidden="true"></span><span>${label}</span>`
            : label;
          return `<button type="button" data-node-status="${st}" data-node-id="${escapeHtml(n.id)}" aria-pressed="${n.status === st}"${loading ? ' data-loading="true"' : ""}${switchBusy ? " disabled" : ""}>${content}</button>`;
        };
        const protos = getNodeProtocols(n);
        const endpointLabel = formatNodeEndpoint(n);
        const trafficSummary = getNodeTrafficSummary(n);
        const barWidth = trafficSummary.totalBytes > 0
          ? Math.max(2, Math.min(100, trafficSummary.usagePercent))
          : 0;
        const warningBadgeHTML = trafficSummary.warningLevel === "exceeded"
          ? '<span class="quota-badge exceeded">超额</span>'
          : trafficSummary.warningLevel === "warning"
            ? '<span class="quota-badge warning">预警</span>'
            : "";
        const trafficTitle = `统计月份：${trafficSummary.periodMonth}\n下行 ↓ ${formatBytes(trafficSummary.rxBytes)} · 上行 ↑ ${formatBytes(trafficSummary.txBytes)}\n月配额：${formatBytes(trafficSummary.monthlyQuotaBytes)}（${formatUsagePercent(trafficSummary.usagePercent)}）`;

        return `
          <div class="node-row ${n.status === "offline" ? "is-offline" : ""}" data-node-id="${escapeHtml(n.id)}" role="row">
            <div class="node-cell-main" role="cell">
              ${flagIcon(n.regionCode)}
              <button type="button" class="node-summary" data-node-detail="${escapeHtml(n.id)}" aria-haspopup="dialog" aria-controls="node-detail-dialog" aria-label="查看 ${escapeHtml(n.name)} 详情与测速" title="点击查看节点详情并测试延迟">
                <strong>${escapeHtml(n.name)}</strong>
                ${n.serverLabel ? `<span>· ${escapeHtml(n.serverLabel)}</span>` : ""}
                <span class="mono">${escapeHtml(n.exitIP || endpointLabel)} · ${escapeHtml(n.id)}</span>
                ${protos.map((p) => `<span class="proto-chip mono">${escapeHtml(p)}</span>`).join(" ")}
                ${n.relay ? '<span class="proto-chip mono">SSH Relay</span>' : ""}
              </button>
            </div>

            <div class="node-status-cell" role="cell">
              <div class="lg-segmented node-status-seg" role="group" aria-label="切换 ${escapeHtml(n.name)} 运行状态">
                ${statusBtn("online", "在线")}
                ${statusBtn("maintenance", "维护中")}
                ${statusBtn("offline", "已停用")}
              </div>
            </div>

            <div class="node-latency-cell" role="cell">
              ${renderNodeLatencyButtonHTML(n)}
            </div>

            <div class="node-quota-cell level-${trafficSummary.warningLevel}" role="cell" title="${escapeHtml(trafficTitle)}">
              <div class="node-quota-head">
                <span class="node-quota-figures mono">
                  <strong>${escapeHtml(formatBytes(trafficSummary.totalBytes))}</strong>
                  <span class="node-quota-sep">/</span>
                  <span>${escapeHtml(formatBytes(trafficSummary.monthlyQuotaBytes))}</span>
                </span>
                <span class="node-quota-right">
                  ${warningBadgeHTML}
                  <span class="node-quota-pct mono">${escapeHtml(formatUsagePercent(trafficSummary.usagePercent))}</span>
                </span>
              </div>
              <div class="node-quota-track" role="progressbar" aria-label="${escapeHtml(n.name)} 本月流量使用率" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${Math.min(100, Math.round(trafficSummary.usagePercent))}">
                <span class="node-quota-fill ${trafficSummary.warningLevel}" style="width:${barWidth}%;"></span>
              </div>
            </div>

            <div class="node-users-cell" role="cell">
              <button type="button" class="node-users-count node-member-trigger mono" data-node-members="${escapeHtml(n.id)}"
                aria-haspopup="dialog" aria-controls="node-members-dialog" aria-label="${escapeHtml(n.name)} 已分配 ${users.length} 人">${users.length} 人</button>
            </div>

            <div class="row-actions-cell" role="cell">
              <div class="lg-menu-anchor">
                <button type="button" class="lg-button" data-size="icon" data-variant="ghost" data-menu-trigger="${escapeHtml(menuId)}" aria-haspopup="menu" aria-expanded="false" aria-label="${escapeHtml(n.name)} 更多操作">
                  ${MORE_ICON_SVG}
                </button>
                <div class="lg-menu-card" id="${escapeHtml(menuId)}" role="menu" aria-label="${escapeHtml(n.name)} 操作菜单">
                  <button type="button" class="lg-menu-item" role="menuitem" data-menu-probe-node="${escapeHtml(n.id)}"${probing ? " disabled" : ""}>
                    <span class="lg-menu-item-left">${probing ? "测速中…" : "测试延迟"}</span>
                  </button>
                  <button type="button" class="lg-menu-item" role="menuitem" data-edit-node="${escapeHtml(n.id)}">
                    <span class="lg-menu-item-left">编辑配置</span>
                  </button>
                  <button type="button" class="lg-menu-item" role="menuitem" data-deploy-node="${escapeHtml(n.id)}">
                    <span class="lg-menu-item-left">部署脚本</span>
                  </button>
                  <div class="lg-menu-sep" role="separator"></div>
                  <button type="button" class="lg-menu-item" role="menuitem" data-destructive="true" data-delete-node="${escapeHtml(n.id)}">
                    <span class="lg-menu-item-left">删除节点</span>
                  </button>
                </div>
              </div>
            </div>
          </div>
        `;
      }).join("");
    }

    const onlineCount = state.nodes.filter((n) => n.status === "online").length;
    const maintCount = state.nodes.filter((n) => n.status === "maintenance").length;
    const offlineCount = state.nodes.filter((n) => n.status === "offline").length;
    const statusParts = [`${onlineCount} 在线`];
    if (maintCount > 0) statusParts.push(`${maintCount} 维护中`);
    if (offlineCount > 0) statusParts.push(`${offlineCount} 已停用`);
    summaryEl.textContent = q
      ? `显示 ${rows.length} / ${state.nodes.length} 个节点 · ${statusParts.join(" · ")}`
      : `共 ${state.nodes.length} 个节点 · ${statusParts.join(" · ")}`;

    const totalTrafficBytes = state.nodes.reduce((sum, n) => sum + getNodeTrafficSummary(n).totalBytes, 0);
    const totalQuotaBytes = state.nodes.reduce((sum, n) => sum + getNodeTrafficSummary(n).monthlyQuotaBytes, 0);
    quotaMetaEl.textContent = `本月总流量 ${formatBytes(totalTrafficBytes)} / ${formatBytes(totalQuotaBytes)}`;

    container.querySelectorAll("[data-node-status]").forEach((btn) => {
      btn.addEventListener("click", () => {
        setNodeStatus(btn.dataset.nodeId, btn.dataset.nodeStatus);
      });
    });

    container.querySelectorAll("[data-probe-node]").forEach((btn) => {
      btn.addEventListener("click", () => {
        probeSingleNode(btn.dataset.probeNode);
      });
    });

    container.querySelectorAll("[data-menu-probe-node]").forEach((btn) => {
      btn.addEventListener("click", () => {
        closeAllMenus();
        probeSingleNode(btn.dataset.menuProbeNode);
      });
    });

    container.querySelectorAll("[data-edit-node]").forEach((btn) => {
      btn.addEventListener("click", () => {
        closeAllMenus();
        const node = state.nodes.find((n) => n.id === btn.dataset.editNode);
        if (node) openNodeDialog(node);
      });
    });

    container.querySelectorAll("[data-deploy-node]").forEach((btn) => {
      btn.addEventListener("click", () => {
        closeAllMenus();
        const node = state.nodes.find((n) => n.id === btn.dataset.deployNode);
        openDeployDialog(node || null);
      });
    });

    container.querySelectorAll("[data-delete-node]").forEach((btn) => {
      btn.addEventListener("click", () => {
        closeAllMenus();
        const node = state.nodes.find((n) => n.id === btn.dataset.deleteNode);
        if (!node) return;
        openConfirmDialog({
          title: `删除节点「${node.name}」`,
          message: `确定移除 ${node.name}（${node.id}）吗？`,
          note: "关联用户下次同步时会自动移除该节点。",
          confirmText: "删除",
          onConfirm: () => deleteNode(node)
        });
      });
    });
  }

  function bumpLocalSyncForNode(nodeId) {
    let count = 0;
    for (const acc of state.accounts) {
      if ((acc.nodeIds || []).includes(nodeId)) {
        acc.syncVersion = (acc.syncVersion || 1) + 1;
        count += 1;
      }
    }
    return count;
  }

  async function setNodeStatus(nodeId, nextStatus) {
    const node = state.nodes.find((n) => n.id === nodeId);
    if (!node || node.status === nextStatus) return;
    const key = `node-status:${nodeId}`;
    const targetKey = `${key}:${nextStatus}`;
    if (state.busyKeys.has(key)) return;
    state.busyKeys.add(key);
    state.busyKeys.add(targetKey);
    renderNodesTable();

    try {
      let affectedCount = 0;
      if (state.mode === "demo") {
        node.status = nextStatus;
        affectedCount = bumpLocalSyncForNode(nodeId);
        pushDemoAudit("admin.node_updated", "node", node.id, {
          name: node.name,
          status: nextStatus,
          changedFields: ["status"],
          affectedUsers: affectedCount
        });
      } else {
        const res = await apiRequest(`/api/v1/admin/nodes/${encodeURIComponent(nodeId)}`, {
          method: "PATCH",
          body: { status: nextStatus }
        });
        if (res?.node) {
          const idx = state.nodes.findIndex((x) => x.id === nodeId);
          if (idx >= 0) {
            const prev = state.nodes[idx];
            state.nodes[idx] = {
              ...prev,
              ...res.node,
              monthlyTraffic: res.node.monthlyTraffic ?? prev.monthlyTraffic
            };
          }
        }
        const localAffected = bumpLocalSyncForNode(nodeId);
        affectedCount = typeof res?.affectedUsers === "number" ? res.affectedUsers : localAffected;
      }
      state.busyKeys.delete(key);
      state.busyKeys.delete(targetKey);
      renderAll();
      const statusLabel = NODE_STATUS_LABELS[nextStatus] || nextStatus;
      if (affectedCount > 0) {
        notify(`「${node.name}」已切换为${statusLabel}，${affectedCount} 位用户将自动同步`);
      } else {
        notify(`「${node.name}」已切换为${statusLabel}`);
      }
    } catch (err) {
      state.busyKeys.delete(key);
      state.busyKeys.delete(targetKey);
      renderNodesTable();
      if (err.status !== 401) notify(err.message || "更新节点状态失败");
    }
  }

  async function probeSingleNode(nodeId, { silent = false } = {}) {
    const node = state.nodes.find((n) => n.id === nodeId);
    if (!node) return { ok: false, skipped: true };
    const key = `node-probe:${nodeId}`;
    if (state.busyKeys.has(key)) return { ok: false, skipped: true };
    state.busyKeys.add(key);
    updateNodeLatencyCell(nodeId);

    try {
      let probe;
      if (state.mode === "demo") {
        await new Promise((resolve) => setTimeout(resolve, 260 + Math.floor(Math.random() * 260)));
        const probedAt = new Date().toISOString();
        const host = node.endpointHost || node.exitIP || "203.0.113.10";
        const port = node.endpointPort && node.endpointPort !== 51820 ? node.endpointPort : 443;
        if (node.status === "offline") {
          node.latencyMs = -1;
          probe = {
            nodeId: node.id,
            ok: false,
            latencyMs: -1,
            target: `${host}:${port}`,
            protocol: "TCP:443",
            method: "tcp",
            error: "连接超时",
            probedAt
          };
        } else {
          const base = node.regionCode === "HK" ? 42 : node.regionCode === "JP" ? 68 : node.regionCode === "SG" ? 95 : 165;
          const jitter = Math.floor(Math.random() * 48);
          const ms = base + jitter;
          node.latencyMs = ms;
          probe = {
            nodeId: node.id,
            ok: true,
            latencyMs: ms,
            target: `${host}:${port}`,
            protocol: "VLESS",
            method: "tcp",
            error: null,
            probedAt
          };
        }
      } else {
        const res = await apiRequest(`/api/v1/admin/nodes/${encodeURIComponent(nodeId)}/probe`, {
          method: "POST"
        });
        probe = res?.probe || null;
        if (res?.node) {
          const idx = state.nodes.findIndex((x) => x.id === nodeId);
          if (idx >= 0) {
            const prev = state.nodes[idx];
            state.nodes[idx] = {
              ...prev,
              ...res.node,
              monthlyTraffic: res.node.monthlyTraffic ?? prev.monthlyTraffic
            };
          }
        }
      }

      if (probe) {
        state.nodeProbeMeta.set(nodeId, probe);
      }
      state.busyKeys.delete(key);
      updateNodeLatencyCell(nodeId);
      if (!silent) {
        renderAccounts();
        if (probe?.ok && probe.latencyMs != null) {
          notify(`「${node.name}」延迟 ${probe.latencyMs} ms${probe.target ? `（${probe.target}）` : ""}`);
        } else if (probe?.latencyMs === -1) {
          notify(`「${node.name}」${probe.error || "连接超时"}${probe.target ? `（${probe.target}）` : ""}`);
        } else {
          notify(`「${node.name}」无法测试：${probe?.error || "未配置可探测地址"}`);
        }
      }
      return {
        ok: Boolean(probe?.ok),
        timeout: probe?.latencyMs === -1,
        skipped: probe?.latencyMs === null,
        probe
      };
    } catch (err) {
      state.busyKeys.delete(key);
      updateNodeLatencyCell(nodeId);
      if (!silent && err.status !== 401) {
        notify(err.message || `测试「${node.name}」延迟失败`);
      }
      return { ok: false, error: err };
    }
  }

  async function probeAllVisibleNodes() {
    const key = "node-probe-all";
    if (state.busyKeys.has(key)) return;
    const targets = getFilteredNodes();
    if (!targets.length) {
      notify("当前没有可测试的节点");
      return;
    }

    const btn = document.getElementById("btn-probe-all-nodes");
    state.busyKeys.add(key);
    setButtonLoading(btn, true, "测速中…");

    const CONCURRENCY = 3;
    let cursor = 0;
    let okCount = 0;
    let timeoutCount = 0;
    let skipCount = 0;
    let failedCount = 0;

    async function worker() {
      while (cursor < targets.length) {
        const current = targets[cursor++];
        if (!current) continue;
        const result = await probeSingleNode(current.id, { silent: true });
        if (result.ok) okCount += 1;
        else if (result.timeout) timeoutCount += 1;
        else if (result.skipped) skipCount += 1;
        else failedCount += 1;
      }
    }

    try {
      const workers = Array.from(
        { length: Math.min(CONCURRENCY, targets.length) },
        () => worker()
      );
      await Promise.all(workers);
      renderAccounts();

      const parts = [];
      if (okCount > 0) parts.push(`${okCount} 个可达`);
      if (timeoutCount > 0) parts.push(`${timeoutCount} 个超时`);
      if (skipCount > 0) parts.push(`${skipCount} 个无探测地址`);
      if (failedCount > 0) parts.push(`${failedCount} 个请求失败`);
      notify(`测速完成：${parts.join("，") || "无结果"}`);
    } finally {
      state.busyKeys.delete(key);
      setButtonLoading(btn, false);
      if (btn) {
        btn.disabled = getFilteredNodes().length === 0;
      }
    }
  }

  function renderDevices() {
    const container = document.getElementById("devices-list");
    const q = state.deviceSearchQuery.trim().toLowerCase();
    const flattened = [];
    for (const acc of state.accounts) {
      for (const dev of (acc.devices || [])) {
        flattened.push({
          ...dev,
          accountId: acc.id,
          username: acc.username,
          avatarId: acc.avatarId || "",
          email: acc.email,
          role: acc.role,
          isAdmin: acc.isAdmin
        });
      }
    }
    flattened.sort((a, b) => new Date(b.lastSeenAt || 0).getTime() - new Date(a.lastSeenAt || 0).getTime());

    const rows = flattened.filter((d) => {
      if (!q) return true;
      return (d.deviceName || "").toLowerCase().includes(q) ||
        (d.tunnelIP || "").toLowerCase().includes(q) ||
        (d.username || "").toLowerCase().includes(q) ||
        (d.osVersion || "").toLowerCase().includes(q);
    });

    if (!rows.length) {
      container.innerHTML = `<div class="empty-state">${flattened.length ? "没有匹配的设备" : "暂无已登录设备"}</div>`;
    } else {
      container.innerHTML = rows.map((d) => {
        const devTraffic = normalizeTrafficTotals(d.monthlyTraffic);
        const trafficTitle = `统计月份：${devTraffic.periodMonth}\n下行 ↓ ${formatBytes(devTraffic.rxBytes)} · 上行 ↑ ${formatBytes(devTraffic.txBytes)}`;
        return `
        <div class="device-row">
          <div style="min-width:0;">
            <div class="device-title">${escapeHtml(d.deviceName || "macOS Device")}</div>
            <div class="device-sub">${escapeHtml(d.osVersion || "macOS")}</div>
          </div>
          <div class="user-cell">
            ${renderUserAvatar(d.avatarId, d.username, { size: "sm" })}
            <div class="user-text">
              <div style="font-size:var(--type-label);font-weight:550;">${escapeHtml(d.username)}</div>
              <div class="user-email">${escapeHtml(d.role || "")}</div>
            </div>
          </div>
          <div><span class="device-ip-pill mono">${escapeHtml(d.tunnelIP || "待分配")}/32</span></div>
          <div class="device-traffic mono ${devTraffic.totalBytes === 0 ? "is-zero" : ""}" title="${escapeHtml(trafficTitle)}">${escapeHtml(formatBytes(devTraffic.totalBytes))}</div>
          <div class="device-seen" title="${escapeHtml(formatLocalDateTime(d.lastSeenAt))}">${escapeHtml(formatRelativeTime(d.lastSeenAt))}</div>
          <div style="display:flex;justify-content:flex-start;">
            <button type="button" class="lg-button" data-size="sm" data-destructive="true" data-revoke-device="${escapeHtml(d.accountId)}|${escapeHtml(d.id)}">撤销</button>
          </div>
        </div>
      `;
      }).join("");
    }

    const totalDevBytes = flattened.reduce((sum, d) => sum + normalizeTrafficTotals(d.monthlyTraffic).totalBytes, 0);
    document.getElementById("devices-summary-text").textContent =
      `共 ${flattened.length} 台设备 · ${state.accounts.filter((a) => (a.devices?.length || 0) > 0).length} 位用户 · 本月流量 ${formatBytes(totalDevBytes)}`;
    renderDevicePolicy(false);

    container.querySelectorAll("[data-revoke-device]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const [accId, devId] = btn.dataset.revokeDevice.split("|");
        promptRevokeDevice(accId, devId, false);
      });
    });
  }

  function normalizeSystemSettings(raw) {
    const min = Number.isInteger(raw?.minMaxDevices) ? raw.minMaxDevices : 1;
    const max = Number.isInteger(raw?.maxMaxDevices) ? raw.maxMaxDevices : 50;
    const parsed = Number(raw?.defaultMaxDevices);
    const defaultMaxDevices = Number.isInteger(parsed) && parsed >= min && parsed <= max ? parsed : 3;
    return {
      defaultMaxDevices,
      minMaxDevices: min,
      maxMaxDevices: max,
      updatedBy: typeof raw?.updatedBy === "string" ? raw.updatedBy : "",
      updatedAt: typeof raw?.updatedAt === "string" && raw.updatedAt ? raw.updatedAt : null
    };
  }

  function getDefaultMaxDevices() {
    return normalizeSystemSettings(state.settings).defaultMaxDevices;
  }

  function renderDevicePolicy(forceSync = false) {
    const input = document.getElementById("setting-default-max-devices");
    const metaEl = document.getElementById("device-policy-meta");
    if (!input) return;
    const cfg = normalizeSystemSettings(state.settings);
    input.min = String(cfg.minMaxDevices);
    input.max = String(cfg.maxMaxDevices);
    if (forceSync || !state.devicePolicyDirty) {
      input.value = String(cfg.defaultMaxDevices);
    }
    if (metaEl) {
      if (cfg.updatedAt) {
        const who = cfg.updatedBy ? `${cfg.updatedBy} · ` : "";
        metaEl.textContent = `当前默认 ${cfg.defaultMaxDevices} 台（${who}${formatRelativeTime(cfg.updatedAt)}修改）`;
      } else {
        metaEl.textContent = `当前默认 ${cfg.defaultMaxDevices} 台`;
      }
    }
  }

  async function saveDevicePolicy(defaultMaxDevices, applyToExistingUsers) {
    if (devicePolicySaving) return;
    devicePolicySaving = true;
    const saveSeq = ++devicePolicySaveSeq;
    const btn = document.getElementById("btn-save-device-policy");
    const checkbox = document.getElementById("setting-apply-existing-users");
    setButtonLoading(btn, true, "保存中…");
    try {
      let affectedUsers = 0;
      if (state.mode === "demo") {
        const prev = getDefaultMaxDevices();
        const updated = {
          ...normalizeSystemSettings(state.settings),
          defaultMaxDevices,
          updatedBy: state.currentUser?.username || "winjay",
          updatedAt: new Date().toISOString()
        };
        demoStore.settings = updated;
        state.settings = updated;
        if (applyToExistingUsers) {
          for (const acc of demoStore.accounts) {
            if (Number(acc.maxDevices) !== defaultMaxDevices) {
              acc.maxDevices = defaultMaxDevices;
              acc.syncVersion = (acc.syncVersion || 1) + 1;
              affectedUsers += 1;
            }
          }
          state.accounts = demoStore.accounts;
        }
        pushDemoAudit("admin.settings_updated", "settings", "default_max_devices", {
          previousDefaultMaxDevices: prev,
          defaultMaxDevices,
          applyToExistingUsers,
          affectedUsers
        });
      } else {
        const res = await apiRequest("/api/v1/admin/settings", {
          method: "PATCH",
          body: { defaultMaxDevices, applyToExistingUsers }
        });
        if (saveSeq !== devicePolicySaveSeq) return;
        if (res?.settings) {
          state.settings = normalizeSystemSettings(res.settings);
        }
        affectedUsers = Number(res?.affectedUsers || 0);
        if (applyToExistingUsers) {
          for (const acc of state.accounts) {
            if (Number(acc.maxDevices) !== defaultMaxDevices) {
              acc.maxDevices = defaultMaxDevices;
              acc.syncVersion = (acc.syncVersion || 1) + 1;
            }
          }
        }
      }
      state.devicePolicyDirty = false;
      if (checkbox) checkbox.checked = false;
      renderDevicePolicy(true);
      renderAll();
      if (applyToExistingUsers) {
        notify(
          affectedUsers > 0
            ? `默认设备上限已设为 ${defaultMaxDevices} 台，并同步更新了 ${affectedUsers} 位现有用户`
            : `默认设备上限已设为 ${defaultMaxDevices} 台（所有现有用户已符合该上限）`
        );
      } else {
        notify(`默认设备上限已设为 ${defaultMaxDevices} 台（后续新建用户生效）`);
      }
    } catch (err) {
      if (saveSeq === devicePolicySaveSeq && err.status !== 401) {
        notify(err.message || "保存设备上限配置失败");
      }
    } finally {
      if (saveSeq === devicePolicySaveSeq) {
        devicePolicySaving = false;
        setButtonLoading(btn, false);
      }
    }
  }

  document.getElementById("setting-default-max-devices")?.addEventListener("input", () => {
    state.devicePolicyDirty = true;
  });

  document.getElementById("device-policy-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    if (devicePolicySaving) return;
    const input = document.getElementById("setting-default-max-devices");
    const checkbox = document.getElementById("setting-apply-existing-users");
    const cfg = normalizeSystemSettings(state.settings);
    const rawVal = Number(input?.value);
    if (!Number.isInteger(rawVal) || rawVal < cfg.minMaxDevices || rawVal > cfg.maxMaxDevices) {
      notify(`默认最大设备数须为 ${cfg.minMaxDevices} 至 ${cfg.maxMaxDevices} 之间的整数`);
      input?.focus();
      return;
    }
    const applyToExistingUsers = Boolean(checkbox?.checked);
    if (applyToExistingUsers) {
      const diffCount = state.accounts.filter((a) => Number(a.maxDevices) !== rawVal).length;
      openConfirmDialog({
        title: `应用设备上限（${rawVal} 台）到全部现有用户`,
        message: diffCount > 0
          ? `确定将默认最大设备数设为 ${rawVal} 台，并同步更新 ${diffCount} 位现有用户的设备上限吗？`
          : `确定将默认最大设备数设为 ${rawVal} 台吗？当前所有用户已为该上限。`,
        note: "此操作不会强制下线已登录设备；若某用户现有设备数超过新上限，仅阻止其继续新增登录设备。",
        confirmText: "确认保存并应用",
        onConfirm: async () => {
          await saveDevicePolicy(rawVal, true);
        }
      });
      return;
    }
    saveDevicePolicy(rawVal, false);
  });

  function promptRevokeDevice(accId, devId, reopenDetail) {
    const acc = state.accounts.find((a) => a.id === accId);
    const dev = acc?.devices?.find((d) => d.id === devId);
    if (!acc || !dev) return;

    openConfirmDialog({
      title: `撤销设备「${dev.deviceName}」`,
      message: `确定要立即撤销 ${acc.username} 的设备 ${dev.deviceName}（${dev.tunnelIP}/32）吗？`,
      note: "该设备的访问与刷新令牌将立即失效，释放其设备配额；下次使用需重新登录。",
      confirmText: "撤销设备",
      onConfirm: async () => {
        await revokeDevice(acc, dev, reopenDetail);
      }
    });
  }

  async function revokeDevice(acc, dev, reopenDetail) {
    if (state.mode === "demo") {
      acc.devices = (acc.devices || []).filter((d) => d.id !== dev.id);
      pushDemoAudit("admin.device_revoked", "device", dev.deviceName, { userId: acc.username, tunnelIP: dev.tunnelIP });
    } else {
      await apiRequest(`/api/v1/admin/accounts/${encodeURIComponent(acc.id)}/devices/${encodeURIComponent(dev.id)}`, {
        method: "DELETE"
      });
      acc.devices = (acc.devices || []).filter((d) => d.id !== dev.id);
    }
    renderAll();
    if (reopenDetail && detailDialog.open) {
      openDetailDialog(acc.id);
    }
    notify(`已撤销 ${acc.username} 的设备「${dev.deviceName}」`);
  }

  // ================================================================
  // TAB 4: Administrators List & Management
  // ================================================================
  function renderAdmins() {
    const container = document.getElementById("admins-list");
    const q = state.adminSearchQuery.trim().toLowerCase();
    const activeCount = state.admins.filter((a) => a.status === "active").length;
    const rows = state.admins.filter((a) => {
      if (!q) return true;
      return (a.username || "").toLowerCase().includes(q) ||
        (a.email || "").toLowerCase().includes(q) ||
        (a.role || "").toLowerCase().includes(q);
    });

    if (!rows.length) {
      container.innerHTML = `<div class="empty-state">${state.admins.length ? "没有匹配的管理员记录" : "暂无管理员账号"}</div>`;
    } else {
      container.innerHTML = rows.map((adm) => {
        const isSelf = Boolean(state.currentUser && state.currentUser.id === adm.id);
        const isDisabled = adm.status === "disabled";
        const isLastActive = adm.status === "active" && activeCount <= 1;
        const canDisableOrDelete = !isSelf && !isLastActive;
        const menuId = `admin-more-${adm.id}`;
        const busy = state.busyKeys.has(`admin-status:${adm.id}`);
        const lastLoginText = adm.lastLoginAt ? formatRelativeTime(adm.lastLoginAt) : "从未登录";
        const lastLoginTitle = adm.lastLoginAt ? formatLocalDateTime(adm.lastLoginAt) : "尚未登录过管理后台";

        const toggleLabel = isDisabled
          ? "启用管理员"
          : isSelf
            ? "当前账号不可禁用"
            : isLastActive
              ? "最后活跃管理员不可禁用"
              : "禁用管理员";
        const deleteLabel = isSelf
          ? "当前账号不可删除"
          : isLastActive
            ? "最后活跃管理员不可删除"
            : "删除管理员";

        return `
          <div class="admin-row ${isDisabled ? "disabled-row" : ""}">
            <div class="user-cell">
              <span class="user-avatar admin">${escapeHtml((adm.username || "A").slice(0, 1).toUpperCase())}</span>
              <div class="user-text">
                <div class="user-name">
                  <span>${escapeHtml(adm.username)}</span>
                  ${isSelf ? '<span class="role-chip admin">当前账号</span>' : ""}
                </div>
                <div class="user-email">${escapeHtml(adm.email)}</div>
              </div>
            </div>

            <div>
              <span class="role-chip admin">${escapeHtml(adm.role || "管理员")}</span>
            </div>

            <div>
              <span class="ms-badge ${isDisabled ? "red" : "green"}">${isDisabled ? "已禁用" : "正常启用"}</span>
            </div>

            <div class="device-seen" title="${escapeHtml(lastLoginTitle)}">${escapeHtml(lastLoginText)}</div>

            <div class="row-actions-cell">
              <div class="lg-menu-anchor">
                <button type="button" class="lg-button" data-size="icon" data-variant="ghost" data-menu-trigger="${escapeHtml(menuId)}" aria-haspopup="menu" aria-expanded="false" aria-label="${escapeHtml(adm.username)} 更多操作">
                  ${MORE_ICON_SVG}
                </button>
                <div class="lg-menu-card" id="${escapeHtml(menuId)}" role="menu" aria-label="${escapeHtml(adm.username)} 操作菜单">
                  <button type="button" class="lg-menu-item" role="menuitem" data-edit-admin="${escapeHtml(adm.id)}">
                    <span class="lg-menu-item-left">编辑 / 重置密码</span>
                  </button>
                  <button type="button" class="lg-menu-item" role="menuitem" data-toggle-admin-status="${escapeHtml(adm.id)}" ${busy || (!isDisabled && !canDisableOrDelete) ? "disabled" : ""}>
                    <span class="lg-menu-item-left">${escapeHtml(toggleLabel)}</span>
                  </button>
                  <div class="lg-menu-sep" role="separator"></div>
                  <button type="button" class="lg-menu-item" role="menuitem" data-destructive="true" data-delete-admin="${escapeHtml(adm.id)}" ${!canDisableOrDelete ? "disabled" : ""}>
                    <span class="lg-menu-item-left">${escapeHtml(deleteLabel)}</span>
                  </button>
                </div>
              </div>
            </div>
          </div>
        `;
      }).join("");
    }

    document.getElementById("admins-summary-text").textContent =
      `共 ${state.admins.length} 位管理员 · ${activeCount} 位启用中`;

    container.querySelectorAll("[data-edit-admin]").forEach((btn) => {
      btn.addEventListener("click", () => {
        closeAllMenus();
        const adm = state.admins.find((a) => a.id === btn.dataset.editAdmin);
        if (adm) openAdminDialog(adm);
      });
    });

    container.querySelectorAll("[data-toggle-admin-status]").forEach((btn) => {
      btn.addEventListener("click", () => {
        closeAllMenus();
        const adm = state.admins.find((a) => a.id === btn.dataset.toggleAdminStatus);
        if (adm) toggleAdminStatus(adm);
      });
    });

    container.querySelectorAll("[data-delete-admin]").forEach((btn) => {
      btn.addEventListener("click", () => {
        closeAllMenus();
        const adm = state.admins.find((a) => a.id === btn.dataset.deleteAdmin);
        if (!adm) return;
        openConfirmDialog({
          title: `删除管理员「${adm.username}」`,
          message: `确定要永久删除管理员 ${adm.username}（${adm.email}）吗？`,
          note: "删除后该账号将立即无法登录控制面后台，操作不可恢复。",
          confirmText: "删除管理员",
          onConfirm: () => deleteAdmin(adm)
        });
      });
    });
  }

  async function toggleAdminStatus(adm) {
    const key = `admin-status:${adm.id}`;
    if (state.busyKeys.has(key)) return;
    const nextStatus = adm.status === "active" ? "disabled" : "active";
    state.busyKeys.add(key);

    try {
      if (state.mode === "demo") {
        adm.status = nextStatus;
        adm.updatedAt = new Date().toISOString();
        pushDemoAudit("admin.admin_updated", "admin", adm.username, {
          username: adm.username,
          status: nextStatus,
          changedFields: ["status"]
        });
      } else {
        const res = await apiRequest(`/api/v1/admin/admins/${encodeURIComponent(adm.id)}`, {
          method: "PATCH",
          body: { status: nextStatus }
        });
        if (res?.admin) {
          const idx = state.admins.findIndex((x) => x.id === adm.id);
          if (idx >= 0) state.admins[idx] = res.admin;
        }
      }
      state.busyKeys.delete(key);
      renderAll();
      notify(`管理员「${adm.username}」已${nextStatus === "active" ? "重新启用" : "禁用"}`);
    } catch (err) {
      state.busyKeys.delete(key);
      renderAdmins();
      if (err.status !== 401) notify(err.message || "更新管理员状态失败");
    }
  }

  async function deleteAdmin(adm) {
    if (state.mode === "demo") {
      demoStore.admins = demoStore.admins.filter((a) => a.id !== adm.id);
      state.admins = demoStore.admins;
      pushDemoAudit("admin.admin_deleted", "admin", adm.username, { username: adm.username });
    } else {
      await apiRequest(`/api/v1/admin/admins/${encodeURIComponent(adm.id)}`, { method: "DELETE" });
      state.admins = state.admins.filter((a) => a.id !== adm.id);
    }
    renderAll();
    notify(`已删除管理员 ${adm.username}`);
  }

  const ACTION_META = {
    "auth.admin_login": { label: "管理员登录后台", dot: "ok", group: "auth" },
    "auth.admin_logout": { label: "管理员退出登录", dot: "", group: "auth" },
    "auth.login": { label: "客户端设备登录", dot: "ok", group: "auth" },
    "auth.logout": { label: "客户端设备登出", dot: "", group: "auth" },
    "auth.account_locked": { label: "连续输错密码锁定", dot: "danger", group: "auth" },
    "admin.bootstrap_initialized": { label: "初始化首位管理员", dot: "ok", group: "admin" },
    "admin.admin_created": { label: "新增管理员", dot: "ok", group: "admin" },
    "admin.admin_updated": { label: "更新管理员", dot: "", group: "admin" },
    "admin.admin_deleted": { label: "删除管理员", dot: "danger", group: "admin" },
    "admin.account_created": { label: "新建用户", dot: "ok", group: "account" },
    "admin.account_updated": { label: "更新用户", dot: "", group: "account" },
    "admin.account_deleted": { label: "删除用户", dot: "danger", group: "account" },
    "admin.account_node_granted": { label: "授予节点权限", dot: "ok", group: "account" },
    "admin.account_node_revoked": { label: "收回节点权限", dot: "warn", group: "account" },
    "admin.account_subscription_granted": { label: "分配订阅", dot: "ok", group: "subscription" },
    "admin.account_subscription_revoked": { label: "收回订阅", dot: "warn", group: "subscription" },
    "admin.subscription_created": { label: "新增订阅", dot: "ok", group: "subscription" },
    "admin.subscription_updated": { label: "更新订阅", dot: "", group: "subscription" },
    "admin.subscription_refreshed": { label: "拉取更新订阅", dot: "ok", group: "subscription" },
    "admin.subscription_deleted": { label: "删除订阅", dot: "danger", group: "subscription" },
    "client.profile_updated": { label: "用户修改资料", dot: "", group: "account" },
    "client.password_changed": { label: "用户修改密码", dot: "warn", group: "auth" },
    "admin.device_revoked": { label: "管理员撤销设备", dot: "danger", group: "device" },
    "client.device_revoked": { label: "用户自行移除设备", dot: "warn", group: "device" },
    "admin.node_created": { label: "新增节点", dot: "ok", group: "node" },
    "admin.node_updated": { label: "修改节点配置/状态", dot: "", group: "node" },
    "admin.node_deleted": { label: "删除节点", dot: "danger", group: "node" },
    "admin.node_enroll_created": { label: "签发节点注册令牌", dot: "ok", group: "node" },
    "admin.node_enrolled": { label: "节点自动注册入库", dot: "ok", group: "node" },
    "admin.session_revoked": { label: "踢出管理员会话", dot: "warn", group: "admin" },
    "admin.cache_cleared": { label: "清理热数据缓存", dot: "", group: "admin" },
    "admin.settings_updated": { label: "修改全局设备上限", dot: "ok", group: "admin" },
    "admin.release_published": { label: "发布客户端版本", dot: "ok", group: "release" },
    "admin.release_updated": { label: "更新客户端版本", dot: "", group: "release" },
    "admin.release_recalled": { label: "撤回版本推送", dot: "warn", group: "release" },
    "admin.release_deleted": { label: "删除客户端版本", dot: "danger", group: "release" }
  };

  const AUDIT_FIELD_LABELS = {
    username: "用户名",
    email: "邮箱",
    role: "角色",
    status: "状态",
    maxDevices: "最大设备数",
    avatarId: "头像",
    password: "密码",
    profile: "资料",
    nodeIds: "节点权限",
    subscriptionIds: "订阅权限",
    assignedUserIds: "分配用户",
    isDefault: "默认分配",
    sourceType: "来源方式",
    sourceUrl: "远程地址",
    rawYaml: "YAML 内容",
    monthlyQuotaBytes: "月流量上限",
    name: "名称",
    regionCode: "地区",
    serverLabel: "机房",
    exitIP: "出口 IP",
    endpointHost: "Endpoint 主机",
    endpointPort: "端口",
    latencyMs: "参考延迟",
    sortOrder: "排序",
    wireGuardConfig: "WireGuard 配置",
    extraProxiesYAML: "附加代理 YAML",
    relay: "SSH 中继",
    config: "配置"
  };

  function formatAuditDetail(entry) {
    const detail = entry.detail && typeof entry.detail === "object" ? entry.detail : {};
    const parts = [];
    if (entry.action === "client.profile_updated") {
      if (detail.previousUsername && detail.username && detail.previousUsername !== detail.username) {
        parts.push(`用户名 ${detail.previousUsername} → ${detail.username}`);
      } else if (detail.username) {
        parts.push(`用户名 ${detail.username}`);
      }
      if (detail.avatarId !== undefined) {
        parts.push(`头像 → ${avatarDisplayLabel(detail.avatarId)}`);
      }
    } else if (entry.action === "client.password_changed") {
      if (detail.username) parts.push(`账号 ${detail.username}`);
      if (typeof detail.revokedOtherDevices === "number") {
        parts.push(
          detail.revokedOtherDevices > 0
            ? `已自动下线其他 ${detail.revokedOtherDevices} 台设备`
            : "密码已更新（无其他在线设备）"
        );
      } else {
        parts.push("已更新密码并下线其他设备");
      }
    } else {
      if (detail.username) parts.push(`账号 ${detail.username}`);
      if (detail.avatarId !== undefined && detail.avatarId !== null) {
        parts.push(`头像 ${avatarDisplayLabel(detail.avatarId)}`);
      }
    }
    if (detail.role) parts.push(`角色 ${detail.role}`);
    if (detail.name) parts.push(`${entry.targetType === "subscription" ? "订阅" : "节点"} ${detail.name}`);
    if (detail.subscriptionName) parts.push(`订阅 ${detail.subscriptionName}`);
    else if (detail.subscriptionId) parts.push(`订阅 ${detail.subscriptionId}`);
    if (detail.nodeId) parts.push(`节点 ${detail.nodeId}`);
    if (detail.status) parts.push(`状态 → ${detail.status}`);
    if (typeof detail.monthlyQuotaBytes === "number" && detail.monthlyQuotaBytes > 0) {
      parts.push(`月上限 ${formatBytes(detail.monthlyQuotaBytes)}`);
    }
    if (entry.action === "admin.settings_updated") {
      if (typeof detail.previousDefaultMaxDevices === "number" && typeof detail.defaultMaxDevices === "number") {
        parts.push(`默认上限 ${detail.previousDefaultMaxDevices} → ${detail.defaultMaxDevices} 台`);
      } else if (typeof detail.defaultMaxDevices === "number") {
        parts.push(`默认上限 ${detail.defaultMaxDevices} 台`);
      }
      if (detail.applyToExistingUsers) {
        parts.push(
          typeof detail.affectedUsers === "number" && detail.affectedUsers > 0
            ? `已同步 ${detail.affectedUsers} 位现有用户`
            : "已勾选同步全部用户（无变更）"
        );
      }
    }
    if (typeof detail.affectedUsers === "number" && detail.affectedUsers > 0 && entry.action !== "admin.settings_updated") {
      parts.push(`触发 ${detail.affectedUsers} 位用户同步`);
    }
    if (detail.deviceName) parts.push(`设备 ${detail.deviceName}`);
    if (detail.tunnelIP) parts.push(`IP ${detail.tunnelIP}/32`);
    if (Array.isArray(detail.changedFields) && detail.changedFields.length) {
      const mapped = detail.changedFields.map((f) => AUDIT_FIELD_LABELS[f] || f);
      parts.push(`变更：${mapped.join("、")}`);
    }
    if (Array.isArray(detail.nodeIds)) {
      parts.push(`初始节点 ${detail.nodeIds.length} 个`);
    }
    if (detail.version) {
      const plat = detail.platform ? `${({ macos: "macOS", windows: "Windows" }[detail.platform] || detail.platform)} ` : "";
      const bld = detail.build ? ` (Build ${detail.build})` : "";
      parts.push(`${plat}v${detail.version}${bld}`);
    }
    if (!parts.length && entry.targetId) {
      parts.push(`${entry.targetType || "target"} · ${entry.targetId}`);
    }
    return parts.join(" · ") || "无附加详情";
  }

  function renderAudit() {
    const container = document.getElementById("audit-list");
    const logs = state.auditLogs.filter((entry) => {
      if (state.auditFilter === "all") return true;
      const meta = ACTION_META[entry.action];
      return meta ? meta.group === state.auditFilter : false;
    });

    if (!logs.length) {
      container.innerHTML = `<div class="empty-state">暂无符合条件的审计日志</div>`;
    } else {
      container.innerHTML = logs.map((entry) => {
        const meta = ACTION_META[entry.action] || { label: entry.action, dot: "" };
        const actorBadge = entry.actorType === "user" ? "用户" : "管理员";
        return `
          <div class="audit-row">
            <div class="audit-left">
              <span class="audit-dot ${meta.dot}" aria-hidden="true"></span>
              <div class="audit-copy">
                <div class="audit-headline">
                  <span class="audit-actor">${escapeHtml(entry.actorName || "system")}</span>
                  <span class="role-chip ${entry.actorType === "user" ? "" : "admin"}">${actorBadge}</span>
                  <span>${escapeHtml(meta.label)}</span>
                  <span class="role-chip mono">${escapeHtml(entry.action)}</span>
                </div>
                <div class="audit-detail">${escapeHtml(formatAuditDetail(entry))}</div>
              </div>
            </div>
            <div class="audit-time mono" title="${escapeHtml(formatLocalDateTime(entry.createdAt))}">${escapeHtml(formatRelativeTime(entry.createdAt))}</div>
          </div>
        `;
      }).join("");
    }

    document.getElementById("audit-summary-text").textContent = `显示 ${logs.length} / ${state.auditLogs.length} 条记录`;
  }

  const TAB_RENDERERS = {
    accounts: () => { renderFilterMenu(); renderAccounts(); },
    nodes: renderNodesTable,
    subscriptions: renderSubscriptionsTable,
    devices: renderDevices,
    admins: () => { renderAdmins(); renderAdminSessions(); renderCacheStats(); },
    releases: renderReleases,
    audit: renderAudit
  };

  function renderTab(tabName) {
    dirtyTabs.delete(tabName);
    TAB_RENDERERS[tabName]?.();
    applySiblingIndices(document.getElementById(`${tabName}-list`));
  }

  // Only the visible tab renders now; the others are marked dirty and render when switched to.
  function renderAll() {
    if (nodeMembersDialog.open) renderNodeMembers();
    if (nodeDetailDialog?.open && nodeDetailDialog.dataset.nodeId) {
      renderNodeDetailDialog(nodeDetailDialog.dataset.nodeId);
    }
    renderSidebarMeta();
    syncReleaseNavBadge();
    for (const tab of Object.keys(TAB_RENDERERS)) dirtyTabs.add(tab);
    renderTab(state.activeTab);
    requestAnimationFrame(syncSidebarActivePill);
  }

  // ================================================================
  // Search & Audit Filter Bindings
  // ================================================================
  function bindListSearch(inputId, listId, apply) {
    document.getElementById(inputId)?.addEventListener("input", debounce((e) => {
      // Filtering must not replay the staggered row entrance animation.
      const listEl = document.getElementById(listId);
      if (listEl) listEl.dataset.noReveal = "1";
      apply(e.target.value);
    }, 150));
  }

  bindListSearch("search-input", "accounts-list", (value) => {
    state.searchQuery = value;
    renderAccounts();
  });
  bindListSearch("node-search-input", "nodes-list", (value) => {
    state.nodeSearchQuery = value;
    renderNodesTable();
  });
  bindListSearch("subscription-search-input", "subscriptions-list", (value) => {
    state.subSearchQuery = value;
    renderSubscriptionsTable();
  });
  bindListSearch("device-search-input", "devices-list", (value) => {
    state.deviceSearchQuery = value;
    renderDevices();
  });
  bindListSearch("admin-search-input", "admins-list", (value) => {
    state.adminSearchQuery = value;
    renderAdmins();
  });

  document.querySelectorAll("[data-audit-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.auditFilter = btn.dataset.auditFilter;
      document.querySelectorAll("[data-audit-filter]").forEach((b) => {
        b.setAttribute("aria-pressed", String(b.dataset.auditFilter === state.auditFilter));
      });
      renderAudit();
    });
  });

  // ================================================================
  // TAB 5: Client App Releases Push & Management
  // ================================================================
  const releasePlatformNames = { macos: "macOS", windows: "Windows" };
  const platformTabs = [...document.querySelectorAll("#release-platform-tabs [role=tab]")];
  const releasePanel = document.getElementById("release-panel");

  function demoReleases(platform = state.releasePlatform) {
    return (demoStore.releases || []).filter(r => r.platform === platform);
  }

  for (const [index, tab] of platformTabs.entries()) {
    tab.addEventListener("click", () => {
      if (tab.dataset.platform === state.releasePlatform) return;
      state.releasePlatform = tab.dataset.platform;
      for (const item of platformTabs) {
        item.setAttribute("aria-selected", String(item === tab));
        item.tabIndex = item === tab ? 0 : -1;
      }
      releasePanel.setAttribute("aria-labelledby", tab.id);
      state.releases = [];
      loadReleases();
    });
    tab.addEventListener("keydown", event => {
      const targets = {
        ArrowLeft: (index + platformTabs.length - 1) % platformTabs.length,
        ArrowRight: (index + 1) % platformTabs.length,
        Home: 0, End: platformTabs.length - 1
      };
      if (!Object.hasOwn(targets, event.key)) return;
      event.preventDefault();
      platformTabs[targets[event.key]].focus();
    });
  }

  function syncReleaseNavBadge() {
    const navBadgeEl = document.getElementById("nav-release-badge");
    const activeRelease = (Array.isArray(state.releases) ? state.releases : []).find((r) => r.isActive);
    if (navBadgeEl) navBadgeEl.textContent = activeRelease ? `v${activeRelease.version}` : "";
  }

  async function loadReleases(silent = true) {
    const request = ++releaseListRequest;
    const platform = state.releasePlatform;
    if (state.mode === "demo") {
      state.releases = demoReleases();
      renderReleases();
      if (!silent) notify("已刷新版本推送列表");
      return true;
    }

    const refreshBtn = document.getElementById("btn-refresh-releases");
    const listEl = document.getElementById("releases-list");
    releasePanel.setAttribute("aria-busy", "true");
    if (!state.releases.length) {
      listEl.innerHTML = skeletonHTML(2);
      document.getElementById("releases-summary-text").textContent = "";
      document.getElementById("releases-active-meta").textContent = "";
    }
    if (!silent) setButtonLoading(refreshBtn, true, "刷新中…");
    try {
      const data = await apiRequest(`/api/v1/admin/releases?platform=${platform}`);
      if (request !== releaseListRequest) return;
      if (data.platform !== platform) throw new Error("服务端返回的平台与所选平台不符");
      state.releases = data.releases.filter(rel => rel.platform === platform);
      renderReleases();
      if (!silent) notify("已刷新版本推送列表");
      return true;
    } catch (err) {
      if (request !== releaseListRequest) return;
      if (!state.releases.length) listEl.textContent = "版本列表加载失败，请刷新重试";
      if (err.status !== 401) notify(err.message || "加载版本推送列表失败");
    } finally {
      if (request === releaseListRequest) {
        releasePanel.removeAttribute("aria-busy");
        setButtonLoading(refreshBtn, false);
      }
    }
  }

  function renderReleases() {
    const container = document.getElementById("releases-list");
    const summaryEl = document.getElementById("releases-summary-text");
    const activeMetaEl = document.getElementById("releases-active-meta");
    if (!container) return;

    const releases = Array.isArray(state.releases) ? state.releases : [];
    const activeRelease = releases.find((r) => r.isActive) || null;
    syncReleaseNavBadge();

    if (!releases.length) {
      container.innerHTML = emptyStateCTA(
        `暂无 ${releasePlatformNames[state.releasePlatform]} 版本`,
        "btn-empty-add-release",
        "推送新版本"
      );
      container.querySelector("#btn-empty-add-release")?.addEventListener("click", () => openReleaseDialog(null));
      summaryEl.textContent = "共 0 条发布记录";
      activeMetaEl.textContent = "当前无生效推送";
      return;
    }

    container.innerHTML = releases.map((rel) => {
      const menuId = `release-more-${rel.id}`;
      const notesFirstLine = String(rel.releaseNotes || "").split(/\r?\n/).find((l) => l.trim()) || "无更新说明";
      const shaShort = rel.sha256 ? `SHA-256: ${rel.sha256.slice(0, 16)}…` : "未配置 SHA-256 校验";
      const publishedRel = formatRelativeTime(rel.publishedAt);
      const publishedFull = `${formatLocalDateTime(rel.publishedAt)}${rel.publishedBy ? ` · ${rel.publishedBy}` : ""}`;
      const busy = state.busyKeys.has(`release:${rel.id}`);
      const safeDownloadHref = sanitizeDownloadHref(rel.downloadUrl);
      const downloadLinkHTML = safeDownloadHref
        ? `<a class="release-url-link mono" href="${escapeHtml(safeDownloadHref)}" target="_blank" rel="noopener noreferrer" title="${escapeHtml(rel.downloadUrl)}">${escapeHtml(rel.downloadUrl)}</a>`
        : `<a class="release-url-link mono" href="#" aria-disabled="true" tabindex="-1" title="下载地址无效">${escapeHtml(rel.downloadUrl || "无效下载地址")}</a>`;

      return `
        <div class="release-row ${rel.isActive ? "" : "inactive-row"}" role="row">
          <div class="release-main" role="cell">
            <div class="release-ver-line">
              <span class="release-ver mono">v${escapeHtml(rel.version)}</span>
              <span class="proto-chip mono">Build ${escapeHtml(String(rel.build || 1))}</span>
              ${rel.forceUpdate ? '<span class="quota-badge warning">强制提醒</span>' : ""}
            </div>
            <div class="release-notes-preview" title="${escapeHtml(rel.releaseNotes || "")}">${escapeHtml(notesFirstLine)}</div>
          </div>

          <div role="cell">
            <span class="ms-badge ${rel.isActive ? "green" : "muted"}">${rel.isActive ? "推送中" : "已停用"}</span>
          </div>

          <div class="release-pkg" role="cell">
            ${downloadLinkHTML}
            <span class="release-sha mono" title="${escapeHtml(rel.sha256 || "")}">${escapeHtml(shaShort)}</span>
          </div>

          <div class="device-seen" role="cell" title="${escapeHtml(publishedFull)}">
            <div>${escapeHtml(publishedRel)}</div>
            <div class="user-email">${escapeHtml(rel.publishedBy || "管理员")}</div>
          </div>

          <div class="row-actions-cell" role="cell">
            <div class="lg-menu-anchor">
              <button type="button" class="lg-button" data-size="icon" data-variant="ghost" data-menu-trigger="${escapeHtml(menuId)}" aria-haspopup="menu" aria-expanded="false" aria-label="v${escapeHtml(rel.version)} 更多操作">
                ${MORE_ICON_SVG}
              </button>
              <div class="lg-menu-card" id="${escapeHtml(menuId)}" role="menu" aria-label="v${escapeHtml(rel.version)} 操作菜单">
                <button type="button" class="lg-menu-item" role="menuitem" data-toggle-release="${escapeHtml(rel.id)}" ${busy ? "disabled" : ""}>
                  <span class="lg-menu-item-left">${rel.isActive ? "撤回推送" : "设为当前推送"}</span>
                </button>
                <button type="button" class="lg-menu-item" role="menuitem" data-edit-release="${escapeHtml(rel.id)}">
                  <span class="lg-menu-item-left">编辑信息</span>
                </button>
                <div class="lg-menu-sep" role="separator"></div>
                <button type="button" class="lg-menu-item" role="menuitem" data-destructive="true" data-delete-release="${escapeHtml(rel.id)}">
                  <span class="lg-menu-item-left">删除记录</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      `;
    }).join("");

    summaryEl.textContent = `共 ${releases.length} 条发布记录`;
    activeMetaEl.textContent = activeRelease
      ? `当前推送：${releasePlatformNames[state.releasePlatform]} v${activeRelease.version} (Build ${activeRelease.build})`
      : "当前无生效推送";

    container.querySelectorAll("[data-toggle-release]").forEach((btn) => {
      btn.addEventListener("click", () => {
        closeAllMenus();
        const rel = state.releases.find((r) => r.id === btn.dataset.toggleRelease);
        if (rel) toggleReleaseActive(rel);
      });
    });

    container.querySelectorAll("[data-edit-release]").forEach((btn) => {
      btn.addEventListener("click", () => {
        closeAllMenus();
        const rel = state.releases.find((r) => r.id === btn.dataset.editRelease);
        if (rel) openReleaseDialog(rel);
      });
    });

    container.querySelectorAll("[data-delete-release]").forEach((btn) => {
      btn.addEventListener("click", () => {
        closeAllMenus();
        const rel = state.releases.find((r) => r.id === btn.dataset.deleteRelease);
        if (!rel) return;
        openConfirmDialog({
          title: `删除发布记录 v${rel.version}`,
          message: `确定要删除 ${releasePlatformNames[rel.platform]} v${rel.version}（Build ${rel.build}）的发布记录吗？`,
          note: rel.isActive ? "该版本当前正在推送，删除后客户端将不再收到此版本更新提示。" : "仅移除历史记录，不影响已安装的客户端。",
          confirmText: "删除",
          onConfirm: () => deleteRelease(rel)
        });
      });
    });
  }

  const releaseDialog = document.getElementById("release-dialog");
  const releaseForm = document.getElementById("release-form");
  const releaseFormError = document.getElementById("release-form-error");
  const releaseGithubBanner = document.getElementById("rel-github-banner");
  const releaseGithubTitle = document.getElementById("rel-github-title");
  const releaseGithubSub = document.getElementById("rel-github-sub");
  const releaseGithubRefetchBtn = document.getElementById("btn-rel-github-refetch");
  let releaseGithubDraft = null;
  let releaseGithubFetchSeq = 0;

  function formatAssetSizeMB(bytes) {
    const n = Number(bytes) || 0;
    if (n <= 0) return "";
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  }

  function setReleaseGithubBannerState(kind, title, sub) {
    if (!releaseGithubBanner) return;
    releaseGithubBanner.hidden = false;
    releaseGithubBanner.classList.remove("ok", "warn");
    if (kind === "ok" || kind === "warn") {
      releaseGithubBanner.classList.add(kind);
    }
    if (releaseGithubTitle) releaseGithubTitle.textContent = title || "";
    if (releaseGithubSub) {
      releaseGithubSub.textContent = sub || "";
      releaseGithubSub.hidden = !sub;
    }
  }

  function applyGithubCandidateToForm(gh) {
    releaseGithubDraft = gh;
    document.getElementById("rel-version").value = gh.version || "";
    document.getElementById("rel-build").value = String(gh.build || 1);
    document.getElementById("rel-download-url").value = gh.downloadUrl || "";
    document.getElementById("rel-sha256").value = gh.sha256 || "";
    document.getElementById("rel-notes").value = gh.releaseNotes || "";

    const submitBtn = document.getElementById("release-submit-btn");
    if (submitBtn && !document.getElementById("rel-id").value.trim()) {
      submitBtn.textContent = `一键发布 v${gh.version}`;
    }

    const sizeLabel = formatAssetSizeMB(gh.asset?.size);
    const titleParts = [`GitHub 最新 ${gh.tagName || `v${gh.version}`}`];
    if (gh.asset?.name) {
      titleParts.push(sizeLabel ? `${gh.asset.name} (${sizeLabel})` : gh.asset.name);
    }
    const subParts = ["已自动填充版本、校验与说明"];
    if (gh.hasR2Bucket) {
      subParts.push(gh.asset?.r2Mirrored ? "安装包已在 R2 缓存（可直接秒发）" : "点击发布时自动同步安装包至 R2");
    }
    if (gh.alreadyPublished) {
      subParts.push("该版本号已发布过，再次发布将覆盖为最新推送");
    }
    setReleaseGithubBannerState("ok", titleParts.join(" · "), subParts.join(" · "));
  }

  async function fetchGithubLatestIntoReleaseDialog() {
    const seq = ++releaseGithubFetchSeq;
    const platform = releaseDialog.dataset.platform;
    releaseGithubDraft = null;
    releaseFormError.textContent = "";
    setReleaseGithubBannerState("loading", "正在自动拉取 GitHub 最新版本与配置…", "拉取完成后将自动填充版本号、安装包链接、SHA-256 与更新说明");
    if (releaseGithubRefetchBtn) {
      setButtonLoading(releaseGithubRefetchBtn, true, "拉取中…");
    }
    try {
      let gh;
      if (state.mode === "demo") {
        if (platform === "windows") throw new Error("演示数据中没有 Windows 安装包");
        await new Promise((r) => setTimeout(r, 220));
        const nextBuild = Math.max(1, ...state.releases.map((r) => Number(r.build) || 0)) + 1;
        gh = {
          platform,
          repo: "winjayzwj/YG-VPN",
          tagName: "v1.0.3",
          version: "1.0.3",
          build: nextBuild,
          downloadUrl: `${window.location.origin}/api/v1/client/release/download/YG-VPN-v1.0.3-macOS-arm64.dmg`,
          sha256: "9c56bf89b8f2923cb5b89556cbef3cb8141bb75f4ade961ac58f0e8c5fbd624e",
          releaseNotes: "- 新增订阅管理与公司导入按人下发\n- 新增代理组业务分类、测速与热切换\n- 全量配置持久化与重启记忆",
          hasR2Bucket: true,
          alreadyPublished: state.releases.some((r) => r.version === "1.0.3"),
          asset: {
            name: "YG-VPN-macOS-arm64.dmg",
            size: 34766955,
            r2Filename: "YG-VPN-v1.0.3-macOS-arm64.dmg",
            r2Mirrored: false
          }
        };
      } else {
        const data = await apiRequest(`/api/v1/admin/releases/github-latest?platform=${platform}`);
        gh = data.github;
      }

      if (seq !== releaseGithubFetchSeq || !releaseDialog.open || document.getElementById("rel-id").value.trim()) {
        return;
      }
      if (!gh || !gh.version || gh.platform !== platform) {
        throw new Error("未获取到有效的 GitHub Release 配置");
      }
      applyGithubCandidateToForm(gh);
    } catch (err) {
      if (seq !== releaseGithubFetchSeq || !releaseDialog.open || document.getElementById("rel-id").value.trim()) {
        return;
      }
      releaseGithubDraft = null;
      setReleaseGithubBannerState(
        "warn",
        "自动拉取 GitHub 失败（仍可手工填写发布）",
        err?.message || "请检查网络或确认 Worker 已配置 GITHUB_TOKEN"
      );
    } finally {
      if (seq === releaseGithubFetchSeq && releaseGithubRefetchBtn) {
        setButtonLoading(releaseGithubRefetchBtn, false);
      }
    }
  }

  function openReleaseDialog(rel) {
    releaseFormError.textContent = "";
    releaseGithubFetchSeq++;
    releaseGithubDraft = null;
    const isEdit = Boolean(rel);
    const platform = rel?.platform || state.releasePlatform;
    releaseDialog.dataset.platform = platform;
    const label = releasePlatformNames[platform];
    setButtonLoading(document.getElementById("release-submit-btn"), false);
    setButtonLoading(releaseGithubRefetchBtn, false);
    document.getElementById("release-dialog-title").textContent = isEdit ? `编辑 ${label} v${rel.version}` : `推送 ${label} 新版本`;
    document.getElementById("release-submit-btn").textContent = isEdit ? "保存修改" : "一键发布";
    document.getElementById("rel-id").value = isEdit ? rel.id : "";
    document.getElementById("rel-version").value = isEdit ? rel.version : "";
    const nextBuild = isEdit
      ? (rel.build || 1)
      : Math.max(1, ...state.releases.map((r) => Number(r.build) || 0)) + (state.releases.length ? 1 : 0);
    document.getElementById("rel-build").value = String(nextBuild);
    document.getElementById("rel-download-url").value = isEdit ? rel.downloadUrl : "";
    document.getElementById("rel-sha256").value = isEdit ? (rel.sha256 || "") : "";
    document.getElementById("rel-notes").value = isEdit ? (rel.releaseNotes || "") : "";
    document.getElementById("rel-active").checked = isEdit ? Boolean(rel.isActive) : true;
    document.getElementById("rel-force").checked = isEdit ? Boolean(rel.forceUpdate) : false;
    if (releaseGithubBanner) {
      releaseGithubBanner.hidden = isEdit;
    }
    releaseDialog.showModal();
    if (isEdit) {
      document.getElementById("rel-version").focus();
    } else {
      fetchGithubLatestIntoReleaseDialog();
    }
  }

  async function quickPublishGithubLatest() {
    const btn = document.getElementById("btn-github-quick-publish");
    if (!btn || btn.disabled) return;
    const platform = state.releasePlatform;
    setButtonLoading(btn, true, "正在同步 GitHub…");
    try {
      if (state.mode === "demo") {
        if (platform === "windows") throw new Error("演示数据中没有 Windows 安装包");
        await new Promise((r) => setTimeout(r, 350));
        const list = demoReleases(platform);
        list.forEach((r) => { r.isActive = false; });
        const nextBuild = Math.max(1, ...list.map((r) => Number(r.build) || 0)) + 1;
        const created = {
          id: `rel_demo_${Date.now().toString(36)}`,
          platform: "macos",
          version: "1.0.3",
          build: nextBuild,
          downloadUrl: `${window.location.origin}/api/v1/client/release/download/YG-VPN-v1.0.3-macOS-arm64.dmg`,
          sha256: "9c56bf89b8f2923cb5b89556cbef3cb8141bb75f4ade961ac58f0e8c5fbd624e",
          releaseNotes: "- 新增订阅管理与公司导入按人下发\n- 新增代理组业务分类、测速与热切换",
          forceUpdate: false,
          isActive: true,
          publishedBy: state.currentUser?.username || "winjay",
          publishedAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        };
        demoStore.releases.unshift(created);
        await loadReleases();
        notify(`已从 GitHub 发布 ${releasePlatformNames[platform]} v${created.version}（Build ${created.build}）`);
        return;
      }

      const data = await apiRequest("/api/v1/admin/releases/github-publish", {
        method: "POST",
        body: { platform, isActive: true, forceUpdate: false }
      });
      await loadReleases(true);
      const rel = data.release;
      const gh = data.github;
      const mirrorTip = gh?.r2Mirrored
        ? (gh.reusedR2Cache ? " · R2 命中缓存" : " · 安装包已同步至 R2")
        : "";
      notify(`已从 GitHub 发布 ${releasePlatformNames[platform]} v${rel?.version || ""}（Build ${rel?.build || 1}）${mirrorTip}`);
    } catch (err) {
      if (err?.status !== 401) {
        notify(err?.message || "从 GitHub 一键发布失败");
      }
    } finally {
      setButtonLoading(btn, false);
    }
  }

  document.getElementById("btn-add-release")?.addEventListener("click", () => openReleaseDialog(null));
  document.getElementById("btn-github-quick-publish")?.addEventListener("click", () => quickPublishGithubLatest());
  document.getElementById("btn-refresh-releases")?.addEventListener("click", () => loadReleases(false));
  releaseGithubRefetchBtn?.addEventListener("click", () => fetchGithubLatestIntoReleaseDialog());

  releaseForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    releaseFormError.textContent = "";
    const id = document.getElementById("rel-id").value.trim();
    const platform = releaseDialog.dataset.platform;
    const version = document.getElementById("rel-version").value.trim().replace(/^[vV]/, "");
    const build = Math.max(1, Number.parseInt(document.getElementById("rel-build").value, 10) || 1);
    const downloadUrl = document.getElementById("rel-download-url").value.trim();
    const sha256 = document.getElementById("rel-sha256").value.trim().toLowerCase();
    const releaseNotes = document.getElementById("rel-notes").value.trim();
    const isActive = document.getElementById("rel-active").checked;
    const forceUpdate = document.getElementById("rel-force").checked;

    if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(version)) {
      releaseFormError.textContent = "版本号格式无效，请使用三段语义化版本（如 1.0.3）";
      return;
    }
    if (!/^https:\/\/\S+$/i.test(downloadUrl)) {
      releaseFormError.textContent = "请填写有效的 HTTPS 安装包下载地址";
      return;
    }
    if (sha256 && !/^[0-9a-f]{64}$/.test(sha256)) {
      releaseFormError.textContent = "SHA-256 应为 64 位十六进制字符串，或留空";
      return;
    }

    const useGithubMirrorPublish =
      !id &&
      Boolean(releaseGithubDraft) &&
      downloadUrl === releaseGithubDraft.downloadUrl;

    const formRequest = ++releaseGithubFetchSeq;
    setButtonLoading(releaseGithubRefetchBtn, false);
    releaseGithubRefetchBtn.disabled = true;
    const submitBtn = document.getElementById("release-submit-btn");
    const loadingText = id
      ? "保存中…"
      : useGithubMirrorPublish && releaseGithubDraft?.hasR2Bucket && !releaseGithubDraft?.asset?.r2Mirrored
        ? "同步安装包并发布…"
        : "发布中…";
    setButtonLoading(submitBtn, true, loadingText);
    try {
      const payload = { platform, version, build, downloadUrl, sha256, releaseNotes, forceUpdate, isActive };
      let mirrorTip = "";
      if (state.mode === "demo") {
        const list = demoReleases(platform);
        if (isActive) list.forEach((r) => { r.isActive = false; });
        if (id) {
          const item = list.find((r) => r.id === id);
          if (item) Object.assign(item, payload, { updatedAt: new Date().toISOString() });
        } else {
          demoStore.releases.unshift({
            id: `rel_demo_${Date.now().toString(36)}`,
            ...payload,
            publishedBy: state.currentUser?.username || "winjay",
            publishedAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
          });
        }
        await loadReleases();
      } else if (id) {
        await apiRequest(`/api/v1/admin/releases/${encodeURIComponent(id)}`, { method: "PATCH", body: payload });
        await loadReleases(true);
      } else if (useGithubMirrorPublish) {
        const res = await apiRequest("/api/v1/admin/releases/github-publish", {
          method: "POST",
          body: {
            platform,
            tagName: releaseGithubDraft.tagName,
            version,
            build,
            sha256,
            releaseNotes,
            forceUpdate,
            isActive
          }
        });
        if (res?.github?.r2Mirrored) {
          mirrorTip = res.github.reusedR2Cache ? "（R2 命中缓存）" : "（安装包已同步至 R2）";
        }
        await loadReleases(true);
      } else {
        await apiRequest("/api/v1/admin/releases", { method: "POST", body: payload });
        await loadReleases(true);
      }
      if (formRequest === releaseGithubFetchSeq) releaseDialog.close();
      notify(`${isActive ? "已推送" : "已保存"} ${releasePlatformNames[platform]} v${version}${mirrorTip}`);
    } catch (err) {
      if (formRequest === releaseGithubFetchSeq) releaseFormError.textContent = err.message || "提交版本信息失败";
    } finally {
      if (formRequest === releaseGithubFetchSeq) {
        setButtonLoading(submitBtn, false);
        releaseGithubRefetchBtn.disabled = false;
      }
    }
  });

  async function toggleReleaseActive(rel) {
    const key = `release:${rel.id}`;
    if (state.busyKeys.has(key)) return;
    const platform = rel.platform;
    const nextActive = !rel.isActive;
    state.busyKeys.add(key);
    if (state.releasePlatform === platform) renderReleases();
    try {
      if (state.mode === "demo") {
        if (nextActive) demoReleases(platform).forEach((r) => { r.isActive = false; });
        rel.isActive = nextActive;
        rel.updatedAt = new Date().toISOString();
      } else {
        await apiRequest(`/api/v1/admin/releases/${encodeURIComponent(rel.id)}`, {
          method: "PATCH",
          body: { platform, isActive: nextActive }
        });
        if (state.releasePlatform === platform) {
          await loadReleases(true);
        }
      }
      notify(nextActive ? `已恢复推送 v${rel.version}` : `已撤回 v${rel.version} 的更新推送`);
    } catch (err) {
      if (err.status !== 401) notify(err.message || "更新推送状态失败");
    } finally {
      state.busyKeys.delete(key);
      if (state.releasePlatform === platform) {
        renderReleases();
      }
    }
  }

  async function deleteRelease(rel) {
    const platform = rel.platform;
    try {
      if (state.mode === "demo") {
        demoStore.releases = (demoStore.releases || []).filter((r) => r.id !== rel.id);
        state.releases = demoReleases();
        renderReleases();
      } else {
        await apiRequest(`/api/v1/admin/releases/${encodeURIComponent(rel.id)}?platform=${platform}`, { method: "DELETE" });
        if (state.releasePlatform === platform) {
          await loadReleases(true);
        }
      }
      notify(`已删除发布记录 v${rel.version}`);
    } catch (err) {
      if (err.status !== 401) notify(err.message || "删除发布记录失败");
    }
  }

  // ================================================================
  // Dialog 1: Create / Edit Account
  // ================================================================
  const accountDialog = document.getElementById("account-dialog");
  const accountForm = document.getElementById("account-form");
  const accountFormError = document.getElementById("account-form-error");
  const accAvatarIdInput = document.getElementById("acc-avatar-id");
  const accAvatarPreview = document.getElementById("acc-avatar-preview");
  const accAvatarName = document.getElementById("acc-avatar-name");
  const accAvatarPreviewBtn = document.getElementById("acc-avatar-preview-btn");
  const accAvatarToggleBtn = document.getElementById("btn-toggle-avatar-picker");
  const accAvatarPanel = document.getElementById("acc-avatar-picker-panel");
  const accAvatarGrid = document.getElementById("acc-avatar-grid");
  const accUsernameInput = document.getElementById("acc-username");
  const accountDialogGuard = createDialogSubmitGuard({
    dialog: accountDialog,
    submitBtnId: "account-submit-btn",
    errorEl: accountFormError,
    fallbackError: "保存用户失败"
  });

  function setAvatarPickerExpanded(expanded) {
    accAvatarPanel.hidden = !expanded;
    accAvatarToggleBtn.setAttribute("aria-expanded", String(expanded));
    accAvatarToggleBtn.textContent = expanded ? "收起" : "选择头像";
  }

  function renderAvatarPickerGrid(selectedId, usernameForFallback) {
    const fallbackInitial = (String(usernameForFallback || "?").trim() || "?").slice(0, 1).toUpperCase();
    const defaultBtn = `
      <button type="button" class="avatar-pick-option" data-pick-avatar="" aria-pressed="${selectedId === ""}">
        <span class="avatar-pick-thumb" id="acc-avatar-default-thumb">${escapeHtml(fallbackInitial)}</span>
        <span class="avatar-pick-label">默认</span>
      </button>
    `;
    const animalBtns = AVATAR_CATALOG.map((item) => `
      <button type="button" class="avatar-pick-option" data-pick-avatar="${escapeHtml(item.id)}" aria-pressed="${selectedId === item.id}" title="${escapeHtml(item.name)} (${escapeHtml(item.id)})">
        <span class="avatar-pick-thumb">
          <img class="avatar-img" src="${escapeHtml(avatarAssetUrl(item.id))}" alt="${escapeHtml(item.name)}" loading="lazy" decoding="async" />
        </span>
        <span class="avatar-pick-label">${escapeHtml(item.name)}</span>
      </button>
    `).join("");
    accAvatarGrid.innerHTML = defaultBtn + animalBtns;
  }

  function syncAccountAvatarPreview(avatarId, usernameForFallback) {
    const normalized = normalizeAvatarId(avatarId);
    accAvatarIdInput.value = normalized;
    const uname = usernameForFallback !== undefined ? usernameForFallback : accUsernameInput.value;
    accAvatarPreview.innerHTML = renderUserAvatar(normalized, uname || "?", { size: "md" });
    accAvatarName.textContent = avatarDisplayLabel(normalized);
    accAvatarGrid.querySelectorAll("[data-pick-avatar]").forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.dataset.pickAvatar === normalized));
    });
  }

  accAvatarToggleBtn.addEventListener("click", () => {
    setAvatarPickerExpanded(accAvatarPanel.hidden);
  });

  accAvatarPreviewBtn.addEventListener("click", () => {
    setAvatarPickerExpanded(accAvatarPanel.hidden);
  });

  accAvatarGrid.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-pick-avatar]");
    if (!btn) return;
    syncAccountAvatarPreview(btn.dataset.pickAvatar || "");
  });

  accUsernameInput.addEventListener("input", () => {
    const fallbackInitial = (accUsernameInput.value.trim() || "?").slice(0, 1).toUpperCase();
    const defaultThumb = document.getElementById("acc-avatar-default-thumb");
    if (defaultThumb) defaultThumb.textContent = fallbackInitial;
    if (!accAvatarIdInput.value) {
      syncAccountAvatarPreview("", accUsernameInput.value);
    }
  });

  function openAccountDialog(existingAcc) {
    accountDialogGuard.beginOpen();
    const isEdit = Boolean(existingAcc);
    accountForm.reset();
    accountFormError.textContent = "";

    document.getElementById("account-dialog-title").textContent = isEdit ? `编辑用户 · ${existingAcc.username}` : "新增用户";
    document.getElementById("account-submit-btn").textContent = isEdit ? "保存" : "创建";
    document.getElementById("acc-id").value = isEdit ? existingAcc.id : "";
    document.getElementById("acc-username").value = isEdit ? existingAcc.username : "";
    document.getElementById("acc-role").value = isEdit ? (existingAcc.role || "") : "成员";
    document.getElementById("acc-email").value = isEdit ? existingAcc.email : "";
    const defaultQuota = getDefaultMaxDevices();
    document.getElementById("acc-quota").value = isEdit ? String(existingAcc.maxDevices || defaultQuota) : String(defaultQuota);

    const initialAvatarId = isEdit ? normalizeAvatarId(existingAcc.avatarId) : "";
    renderAvatarPickerGrid(initialAvatarId, isEdit ? existingAcc.username : "");
    syncAccountAvatarPreview(initialAvatarId, isEdit ? existingAcc.username : "");
    setAvatarPickerExpanded(false);

    const statusField = document.getElementById("acc-status-field");
    statusField.hidden = !isEdit;
    document.getElementById("acc-status").value = isEdit ? (existingAcc.status || "active") : "active";

    const pwLabel = document.getElementById("acc-password-label");
    const pwField = document.getElementById("acc-password");
    pwLabel.textContent = isEdit ? "重置密码" : "初始密码";
    pwField.value = isEdit ? "" : "123456";
    pwField.placeholder = isEdit ? "留空保持不变" : "默认 123456";

    const selectedNodes = isEdit
      ? new Set(existingAcc.nodeIds || [])
      : new Set(state.nodes.length ? [state.nodes[0].id] : []);

    document.getElementById("acc-node-picks").innerHTML = state.nodes.map((n) => {
      const statusTag = n.status === "maintenance"
        ? '<span style="margin-left:auto;font-size:var(--type-caption);color:var(--lg-warn);font-weight:600;flex-shrink:0;">维护</span>'
        : n.status === "offline"
          ? '<span style="margin-left:auto;font-size:var(--type-caption);color:var(--lg-muted);font-weight:600;flex-shrink:0;">已停用</span>'
          : "";
      return `
        <label class="node-pick">
          <input type="checkbox" name="nodeIds" value="${escapeHtml(n.id)}" ${selectedNodes.has(n.id) ? "checked" : ""} />
          ${flagIcon(n.regionCode)}
          <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(n.name)}</span>
          ${statusTag}
        </label>
      `;
    }).join("");

    const selectedSubs = isEdit
      ? new Set(existingAcc.subscriptionIds || [])
      : new Set(state.subscriptions.filter((s) => s.isDefault && s.status === "active").map((s) => s.id));
    const subPicksField = document.getElementById("acc-subs-field");
    const subPicksContainer = document.getElementById("acc-sub-picks");
    if (subPicksField && subPicksContainer) {
      subPicksField.hidden = state.subscriptions.length === 0;
      subPicksContainer.innerHTML = state.subscriptions.map((s) => {
        const tag = s.status === "disabled"
          ? '<span style="margin-left:auto;font-size:var(--type-caption);color:var(--lg-muted);font-weight:600;flex-shrink:0;">停用</span>'
          : s.isDefault
            ? '<span style="margin-left:auto;font-size:var(--type-caption);color:#4F46E5;font-weight:600;flex-shrink:0;">默认</span>'
            : `<span class="mono" style="margin-left:auto;font-size:var(--type-caption);color:var(--lg-subtle);flex-shrink:0;">${Number(s.proxyCount || 0)} 节点</span>`;
        return `
          <label class="node-pick">
            <input type="checkbox" name="subscriptionIds" value="${escapeHtml(s.id)}" ${selectedSubs.has(s.id) ? "checked" : ""} />
            <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(s.name)}</span>
            ${tag}
          </label>
        `;
      }).join("");
    }

    accountDialog.showModal();
  }

  document.getElementById("btn-add-account").addEventListener("click", () => openAccountDialog(null));

  accountForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (accountDialogGuard.isBusy()) return;
    accountFormError.textContent = "";
    const fd = new FormData(accountForm);
    const editingId = String(fd.get("accountId") || "").trim();
    const username = String(fd.get("username") || "").trim();
    const email = String(fd.get("email") || "").trim();
    const role = String(fd.get("role") || "").trim();
    const avatarId = normalizeAvatarId(fd.get("avatarId"));
    const password = String(fd.get("password") || "");
    const defaultQuota = getDefaultMaxDevices();
    const maxDevices = Math.max(1, Math.min(50, Number(fd.get("maxDevices") || defaultQuota)));
    const status = String(fd.get("status") || "active");
    const nodeIds = fd.getAll("nodeIds").map(String);
    const subscriptionIds = fd.getAll("subscriptionIds").map(String);

    if (!username || !email) {
      accountFormError.textContent = "请填写用户名与有效邮箱。";
      return;
    }
    if (password && password.length < 6) {
      accountFormError.textContent = "密码长度至少需要 6 位。";
      return;
    }

    await accountDialogGuard.run(editingId ? "保存中…" : "创建中…", async (closeIfCurrent) => {
      if (editingId) {
        const payload = { username, email, role, avatarId, status, maxDevices, nodeIds, subscriptionIds };
        if (password) payload.password = password;

        if (state.mode === "demo") {
          const acc = state.accounts.find((a) => a.id === editingId);
          if (acc) {
            const avatarChanged = normalizeAvatarId(acc.avatarId) !== avatarId;
            acc.username = username;
            acc.email = email;
            acc.role = role || "成员";
            acc.avatarId = avatarId;
            acc.status = status;
            acc.maxDevices = maxDevices;
            acc.nodeIds = nodeIds;
            acc.subscriptionIds = subscriptionIds;
            acc.syncVersion = (acc.syncVersion || 1) + 1;
            if (status === "disabled") acc.devices = [];
            syncDemoAssignedCounts();
            const changedFields = ["profile"];
            if (avatarChanged) changedFields.push("avatarId");
            if (password) changedFields.push("password");
            pushDemoAudit("admin.account_updated", "user", username, { username, avatarId, status, changedFields });
          }
        } else {
          const res = await apiRequest(`/api/v1/admin/accounts/${encodeURIComponent(editingId)}`, {
            method: "PATCH",
            body: payload
          });
          if (res?.account) {
            const idx = state.accounts.findIndex((a) => a.id === editingId);
            if (idx >= 0) {
              const prev = state.accounts[idx];
              state.accounts[idx] = {
                ...prev,
                ...res.account,
                monthlyTraffic: res.account.monthlyTraffic ?? prev.monthlyTraffic,
                nodeTraffic: res.account.nodeTraffic ?? prev.nodeTraffic
              };
            }
            syncLocalSubBindingsFromAccounts();
          }
        }
        closeIfCurrent();
        if (state.currentUser) renderAll();
        notify(`已更新用户 ${username}`);
      } else {
        let generatedPassword = "";
        if (state.mode === "demo") {
          generatedPassword = password ? "" : "123456";
          const newAcc = {
            id: `00000000-0000-4000-8000-${String(Date.now()).slice(-12)}`,
            username,
            email,
            role: role || "成员",
            avatarId,
            isAdmin: false,
            accountType: "user",
            status: "active",
            maxDevices,
            expiresAt: null,
            syncVersion: 1,
            nodeIds,
            defaultNodeId: nodeIds[0] || null,
            subscriptionIds,
            monthlyTraffic: {
              periodMonth: currentPeriodMonth(),
              rxBytes: 0,
              txBytes: 0,
              totalBytes: 0
            },
            nodeTraffic: [],
            devices: []
          };
          demoStore.accounts.push(newAcc);
          syncDemoAssignedCounts();
          pushDemoAudit("admin.account_created", "user", username, { username, avatarId, maxDevices, nodeIds, subscriptionIds });
        } else {
          const res = await apiRequest("/api/v1/admin/accounts", {
            method: "POST",
            body: { username, email, password, role, avatarId, maxDevices, nodeIds, subscriptionIds }
          });
          if (res?.account) {
            state.accounts.push(res.account);
            syncLocalSubBindingsFromAccounts();
          }
          generatedPassword = res?.generatedPassword || "";
        }

        closeIfCurrent();
        if (state.currentUser) renderAll();
        const usedDefaultPw = (!password.trim() && (!generatedPassword || generatedPassword === "123456")) || password === "123456";
        if (generatedPassword && generatedPassword !== "123456" && state.currentUser) {
          openSecretDialog(username, generatedPassword, "用户");
        } else {
          notify(usedDefaultPw ? `已创建用户 ${username}（初始密码 123456）` : `已创建用户 ${username}`);
        }
      }
    });
  });

  async function deleteAccount(acc) {
    if (state.mode === "demo") {
      demoStore.accounts = demoStore.accounts.filter((a) => a.id !== acc.id);
      state.accounts = demoStore.accounts;
      syncDemoAssignedCounts();
      pushDemoAudit("admin.account_deleted", "user", acc.username, { username: acc.username });
    } else {
      await apiRequest(`/api/v1/admin/accounts/${encodeURIComponent(acc.id)}`, { method: "DELETE" });
      state.accounts = state.accounts.filter((a) => a.id !== acc.id);
      syncLocalSubBindingsFromAccounts();
    }
    renderAll();
    notify(`已删除用户 ${acc.username}`);
  }

  // ================================================================
  // Dialog 6: Create / Edit Administrator
  // ================================================================
  const adminDialog = document.getElementById("admin-dialog");
  const adminForm = document.getElementById("admin-form");
  const adminFormError = document.getElementById("admin-form-error");
  const adminDialogGuard = createDialogSubmitGuard({
    dialog: adminDialog,
    submitBtnId: "admin-submit-btn",
    errorEl: adminFormError,
    fallbackError: "保存管理员失败"
  });

  function openAdminDialog(existingAdmin) {
    adminDialogGuard.beginOpen();
    const isEdit = Boolean(existingAdmin);
    adminForm.reset();
    adminFormError.textContent = "";

    document.getElementById("admin-dialog-title").textContent = isEdit ? `编辑管理员 · ${existingAdmin.username}` : "新增管理员";
    document.getElementById("admin-submit-btn").textContent = isEdit ? "保存修改" : "创建管理员";
    document.getElementById("adm-id").value = isEdit ? existingAdmin.id : "";
    document.getElementById("adm-username").value = isEdit ? existingAdmin.username : "";
    document.getElementById("adm-role").value = isEdit ? (existingAdmin.role || "") : "管理员";
    document.getElementById("adm-email").value = isEdit ? existingAdmin.email : "";

    const statusField = document.getElementById("adm-status-field");
    const statusSelect = document.getElementById("adm-status");
    const statusHint = document.getElementById("adm-status-hint");
    statusField.hidden = !isEdit;
    statusSelect.value = isEdit ? (existingAdmin.status || "active") : "active";

    const activeCount = state.admins.filter((a) => a.status === "active").length;
    const isSelf = Boolean(isEdit && state.currentUser && state.currentUser.id === existingAdmin.id);
    const isLastActive = Boolean(isEdit && existingAdmin.status === "active" && activeCount <= 1);
    const lockStatus = isSelf || isLastActive;
    statusSelect.disabled = lockStatus;
    if (lockStatus) {
      statusHint.hidden = false;
      statusHint.textContent = isSelf
        ? "当前登录的管理员不可禁用自身。"
        : "至少保留一个启用状态的管理员，不可禁用最后一个活跃管理员。";
    } else {
      statusHint.hidden = true;
      statusHint.textContent = "";
    }

    const pwLabel = document.getElementById("adm-password-label");
    const pwField = document.getElementById("adm-password");
    pwLabel.textContent = isEdit ? "重置密码" : "初始密码";
    pwField.placeholder = isEdit ? "留空保持不变" : "留空自动生成";

    adminDialog.showModal();
  }

  document.getElementById("btn-add-admin").addEventListener("click", () => openAdminDialog(null));

  adminForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (adminDialogGuard.isBusy()) return;
    adminFormError.textContent = "";
    const fd = new FormData(adminForm);
    const editingId = String(fd.get("adminId") || "").trim();
    const username = String(fd.get("username") || "").trim();
    const email = String(fd.get("email") || "").trim();
    const role = String(fd.get("role") || "").trim();
    const password = String(fd.get("password") || "");
    const statusEl = document.getElementById("adm-status");
    const status = statusEl.disabled ? undefined : String(fd.get("status") || "active");

    if (!username || !email) {
      adminFormError.textContent = "请填写管理员用户名与有效邮箱。";
      return;
    }
    if (password && password.length < 6) {
      adminFormError.textContent = "密码长度至少需要 6 位。";
      return;
    }

    await adminDialogGuard.run(editingId ? "保存中…" : "创建中…", async (closeIfCurrent) => {
      if (editingId) {
        const payload = { username, email, role: role || "管理员" };
        if (status) payload.status = status;
        if (password) payload.password = password;

        if (state.mode === "demo") {
          const adm = state.admins.find((a) => a.id === editingId);
          if (adm) {
            adm.username = username;
            adm.email = email;
            adm.role = role || "管理员";
            if (status) adm.status = status;
            adm.updatedAt = new Date().toISOString();
            if (state.currentUser && state.currentUser.id === editingId) {
              state.currentUser.username = adm.username;
              state.currentUser.email = adm.email;
              state.currentUser.role = adm.role;
            }
            pushDemoAudit("admin.admin_updated", "admin", username, {
              username,
              status: adm.status,
              changedFields: password ? ["profile", "password"] : ["profile"]
            });
          }
        } else {
          const res = await apiRequest(`/api/v1/admin/admins/${encodeURIComponent(editingId)}`, {
            method: "PATCH",
            body: payload
          });
          if (res?.admin) {
            const idx = state.admins.findIndex((a) => a.id === editingId);
            if (idx >= 0) state.admins[idx] = res.admin;
            if (state.currentUser && state.currentUser.id === editingId) {
              state.currentUser.username = res.admin.username;
              state.currentUser.email = res.admin.email;
              state.currentUser.role = res.admin.role;
            }
          }
        }
        closeIfCurrent();
        if (state.currentUser) renderAll();
        notify(`已更新管理员 ${username}`);
      } else {
        let generatedPassword = "";
        if (state.mode === "demo") {
          generatedPassword = password ? "" : `ygA-${Math.random().toString(36).slice(2, 10)}!9`;
          const nowIso = new Date().toISOString();
          const newAdm = {
            id: `00000000-0000-4000-8000-${String(Date.now()).slice(-12)}`,
            username,
            email,
            role: role || "管理员",
            status: "active",
            lastLoginAt: null,
            createdAt: nowIso,
            updatedAt: nowIso
          };
          demoStore.admins.push(newAdm);
          pushDemoAudit("admin.admin_created", "admin", username, { username, email, role: newAdm.role });
        } else {
          const res = await apiRequest("/api/v1/admin/admins", {
            method: "POST",
            body: { username, email, password, role: role || "管理员" }
          });
          if (res?.admin) state.admins.push(res.admin);
          generatedPassword = res?.generatedPassword || "";
        }

        closeIfCurrent();
        if (state.currentUser) renderAll();
        if (generatedPassword && state.currentUser) {
          openSecretDialog(username, generatedPassword, "管理员");
        } else {
          notify(`已创建管理员 ${username}`);
        }
      }
    });
  });

  // ================================================================
  // Dialog 2: Account Devices & Sync Preview
  // ================================================================
  const detailDialog = document.getElementById("detail-dialog");

  function openDetailDialog(accId) {
    const acc = state.accounts.find((a) => a.id === accId);
    if (!acc) return;
    const nids = acc.nodeIds || [];
    const assigned = state.nodes.filter((n) => nids.includes(n.id));
    const sids = acc.subscriptionIds || [];
    const assignedSubs = state.subscriptions.filter((s) => sids.includes(s.id));
    const devs = acc.devices || [];
    const userTraffic = normalizeTrafficTotals(acc.monthlyTraffic);
    const nodeBreakdown = (Array.isArray(acc.nodeTraffic) ? acc.nodeTraffic : [])
      .map((item) => {
        const rxBytes = Math.max(0, Number(item?.rxBytes) || 0);
        const txBytes = Math.max(0, Number(item?.txBytes) || 0);
        const totalRaw = Number(item?.totalBytes);
        const totalBytes = Number.isFinite(totalRaw) && totalRaw >= 0 ? totalRaw : rxBytes + txBytes;
        return { nodeId: String(item?.nodeId || ""), rxBytes, txBytes, totalBytes };
      })
      .filter((item) => item.nodeId && item.totalBytes > 0)
      .sort((a, b) => b.totalBytes - a.totalBytes);
    const maxNodeTraffic = nodeBreakdown.length ? nodeBreakdown[0].totalBytes : 0;
    const isDisabled = acc.status === "disabled";

    document.getElementById("detail-dialog-title").textContent = `${acc.username} · 流量与设备详情`;
    document.getElementById("detail-dialog-body").innerHTML = `
      <div class="detail-profile-hero">
        <div class="detail-profile-main">
          ${renderUserAvatar(acc.avatarId, acc.username, { size: "lg" })}
          <div class="user-text">
            <div class="user-name">
              <span>${escapeHtml(acc.username)}</span>
              <span class="role-chip">${escapeHtml(acc.role || "成员")}</span>
              ${isDisabled ? '<span class="role-chip disabled">已停用</span>' : ""}
            </div>
            <div class="user-email">${escapeHtml(acc.email || "")}</div>
            <div class="user-email mono" style="font-size:var(--type-caption);margin-top:2px;">同步版本 v${acc.syncVersion || 1}${normalizeAvatarId(acc.avatarId) ? ` · ${escapeHtml(avatarDisplayLabel(acc.avatarId))}` : ""}</div>
          </div>
        </div>
        <div class="detail-traffic-summary">
          <div class="detail-traffic-kicker mono">本月流量 · ${escapeHtml(userTraffic.periodMonth)}</div>
          <div class="detail-traffic-total mono">${escapeHtml(formatBytes(userTraffic.totalBytes))}</div>
          <div class="detail-traffic-sub mono">↓ ${escapeHtml(formatBytes(userTraffic.rxBytes))} · ↑ ${escapeHtml(formatBytes(userTraffic.txBytes))}</div>
        </div>
      </div>

      <div class="detail-section-head">
        <span>按节点流量明细</span>
        <span class="mono">${escapeHtml(userTraffic.periodMonth)}</span>
      </div>
      <div class="detail-node-traffic-list">
        ${nodeBreakdown.length ? nodeBreakdown.map((item) => {
          const node = state.nodes.find((n) => n.id === item.nodeId);
          const sharePct = userTraffic.totalBytes > 0
            ? Math.round((item.totalBytes / userTraffic.totalBytes) * 1000) / 10
            : 0;
          const barPct = maxNodeTraffic > 0 ? Math.max(4, Math.round((item.totalBytes / maxNodeTraffic) * 100)) : 0;
          return `
            <div class="detail-node-traffic-row">
              <div class="detail-node-traffic-top">
                <span class="detail-node-traffic-name">
                  ${node ? flagIcon(node.regionCode) : ""}
                  <span>${escapeHtml(node ? node.name : item.nodeId)}</span>
                </span>
                <span class="detail-node-traffic-val mono">${escapeHtml(formatBytes(item.totalBytes))}</span>
              </div>
              <div class="detail-node-bar-track" aria-hidden="true">
                <span class="detail-node-bar-fill" style="width:${barPct}%;"></span>
              </div>
              <div class="detail-node-traffic-sub mono">↓ ${escapeHtml(formatBytes(item.rxBytes))} · ↑ ${escapeHtml(formatBytes(item.txBytes))} · 占比 ${escapeHtml(formatUsagePercent(sharePct))}</div>
            </div>
          `;
        }).join("") : '<div style="font-size:var(--type-label);color:var(--lg-subtle);padding:4px 0;">本月暂无节点流量记录。</div>'}
      </div>

      <div class="detail-section-head">
        <span>可同步节点（${assigned.length}）</span>
        <span class="mono">v${acc.syncVersion || 1}</span>
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:14px;">
        ${assigned.map((n) => {
          const cls = n.status === "maintenance" ? "maint" : n.status === "offline" ? "offline" : "";
          const suffix = n.status === "maintenance" ? " · 维护" : n.status === "offline" ? " · 已停用" : "";
          return `<span class="node-chip ${cls}">${flagIcon(n.regionCode)}<span>${escapeHtml(n.name)}${suffix}</span></span>`;
        }).join("") || '<span style="font-size:var(--type-meta);color:var(--lg-subtle);">未分配节点</span>'}
      </div>

      <div class="detail-section-head">
        <span>可同步订阅（${assignedSubs.length}）</span>
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:14px;">
        ${assignedSubs.map((s) => {
          const cls = s.status === "disabled" ? "disabled" : "";
          const suffix = s.status === "disabled" ? " · 已停用" : ` · ${Number(s.proxyCount || 0)} 节点`;
          return `<span class="sub-chip ${cls}"><span>${escapeHtml(s.name)}${suffix}</span></span>`;
        }).join("") || '<span style="font-size:var(--type-meta);color:var(--lg-subtle);">未分配订阅</span>'}
      </div>

      <div class="detail-section-head">
        <span>已绑定设备（${devs.length} / ${acc.maxDevices}）</span>
      </div>
      <div style="display:flex;flex-direction:column;gap:8px;">
        ${devs.length ? devs.map((d) => {
          const devTraffic = normalizeTrafficTotals(d.monthlyTraffic, userTraffic.periodMonth);
          return `
          <div class="detail-device-card">
            <div style="min-width:0;">
              <div style="font-size:var(--type-label);font-weight:600;">${escapeHtml(d.deviceName || "macOS Device")}</div>
              <div class="mono" style="font-size:var(--type-meta);color:var(--lg-muted);">${escapeHtml(d.tunnelIP || "-")}/32 · ${escapeHtml(formatRelativeTime(d.lastSeenAt))} · 本月 ${escapeHtml(formatBytes(devTraffic.totalBytes))}</div>
            </div>
            <button type="button" class="lg-button" data-size="sm" data-destructive="true" data-detail-revoke="${escapeHtml(acc.id)}|${escapeHtml(d.id)}">撤销</button>
          </div>
        `;
        }).join("") : '<div style="font-size:var(--type-label);color:var(--lg-subtle);padding:8px 0;">尚无设备登录，首次登录将自动签发独立隧道 IP。</div>'}
      </div>
    `;

    document.getElementById("detail-dialog-body").querySelectorAll("[data-detail-revoke]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const [aId, dId] = btn.dataset.detailRevoke.split("|");
        promptRevokeDevice(aId, dId, true);
      });
    });

    if (!detailDialog.open) detailDialog.showModal();
  }

  // ================================================================
  // Dialog 3: Create / Edit Server Node (with .conf Import & Config Hydration)
  // ================================================================
  const nodeDialog = document.getElementById("node-dialog");
  const nodeForm = document.getElementById("node-form");
  const nodeFormError = document.getElementById("node-form-error");
  const nodeWgInput = document.getElementById("node-wg");
  const nodeExtraInput = document.getElementById("node-extra");
  const nodeWgFileInput = document.getElementById("node-wg-file");
  const exportWgBtn = document.getElementById("btn-export-wg-file");
  const relayDetailsEl = document.getElementById("node-relay-details");
  let editingNodeHadRelay = false;

  const nodeHydratableInputs = [
    nodeWgInput,
    nodeExtraInput,
    document.getElementById("node-endpoint-host"),
    document.getElementById("node-endpoint-port"),
    document.getElementById("node-monthly-quota-gb"),
    document.getElementById("node-relay-host"),
    document.getElementById("node-relay-user"),
    document.getElementById("node-relay-port")
  ];
  nodeHydratableInputs.forEach((el) => {
    el?.addEventListener("input", () => { el.dataset.dirty = "1"; });
  });

  const nodeDialogGuard = createDialogSubmitGuard({
    dialog: nodeDialog,
    submitBtnId: "node-submit-btn",
    errorEl: nodeFormError,
    fallbackError: "保存节点失败",
    smoothClose: true,
    onClose() {
      nodeWgInput.classList.remove("is-loading");
      nodeExtraInput.classList.remove("is-loading");
    }
  });

  function parseWireGuardConfText(text) {
    const out = { endpointHost: "", endpointPort: "", exitIP: "" };
    const epMatch = text.match(/^\s*Endpoint\s*=\s*(.+)$/im);
    if (epMatch) {
      const raw = epMatch[1].trim();
      const v6 = raw.match(/^\[([^\]]+)\]:(\d+)$/);
      if (v6) {
        out.endpointHost = v6[1];
        out.endpointPort = v6[2];
      } else {
        const idx = raw.lastIndexOf(":");
        if (idx > 0) {
          out.endpointHost = raw.slice(0, idx).trim();
          out.endpointPort = raw.slice(idx + 1).trim();
          if (/^\d{1,3}(\.\d{1,3}){3}$/.test(out.endpointHost)) {
            out.exitIP = out.endpointHost;
          }
        }
      }
    }
    return out;
  }

  function guessRegionFromText(text) {
    const s = String(text || "").toLowerCase();
    if (s.includes("japan") || s.includes("tokyo") || s.includes("jp") || s.includes("日本")) return "JP";
    if (s.includes("singapore") || s.includes("sg") || s.includes("新加坡")) return "SG";
    if (s.includes("hong") || s.includes("hk") || s.includes("香港")) return "HK";
    if (s.includes("taiwan") || s.includes("tw") || s.includes("台湾")) return "TW";
    if (s.includes("korea") || s.includes("kr") || s.includes("韩国")) return "KR";
    if (s.includes("london") || s.includes("uk") || s.includes("gb") || s.includes("英国")) return "GB";
    if (s.includes("frankfurt") || s.includes("de") || s.includes("德国")) return "DE";
    if (s.includes("us") || s.includes("usa") || s.includes("美国")) return "US";
    return null;
  }

  function syncExportWgButton() {
    exportWgBtn.hidden = !nodeWgInput.value.trim();
  }

  nodeWgInput.addEventListener("input", syncExportWgButton);

  document.getElementById("btn-import-wg-file").addEventListener("click", () => {
    nodeWgFileInput.value = "";
    nodeWgFileInput.click();
  });

  nodeWgFileInput.addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reqSeq = nodeDialogGuard.seq;
    try {
      const content = (await file.text()).replace(/^\uFEFF/, "").trim();
      if (!content || reqSeq !== nodeDialogGuard.seq || !nodeDialog.open) return;
      nodeWgInput.value = content;
      nodeWgInput.dataset.dirty = "1";
      syncExportWgButton();

      const parsed = parseWireGuardConfText(content);
      const hostEl = document.getElementById("node-endpoint-host");
      const portEl = document.getElementById("node-endpoint-port");
      const exitEl = document.getElementById("node-exit-ip");
      const nameEl = document.getElementById("node-name");
      const regionEl = document.getElementById("node-region");

      if (parsed.endpointHost && !hostEl.value.trim()) {
        hostEl.value = parsed.endpointHost;
        hostEl.dataset.dirty = "1";
      }
      if (parsed.endpointPort && !portEl.value.trim()) {
        portEl.value = parsed.endpointPort;
        portEl.dataset.dirty = "1";
      }
      if (parsed.exitIP && !exitEl.value.trim()) exitEl.value = parsed.exitIP;
      if (!nameEl.value.trim()) {
        nameEl.value = file.name.replace(/\.[^.]+$/, "");
      }
      const guessed = guessRegionFromText(file.name);
      if (guessed && regionEl.querySelector(`option[value="${cssEscape(guessed)}"]`)) {
        regionEl.value = guessed;
      }
      notify(`已导入 ${file.name}`);
    } catch (_) {
      notify("读取配置文件失败");
    }
  });

  exportWgBtn.addEventListener("click", () => {
    const text = nodeWgInput.value.trim();
    if (!text) return;
    const nodeId = (document.getElementById("node-id").value || document.getElementById("node-name").value || "yg-node").trim();
    const filename = `${nodeId.replace(/[^a-zA-Z0-9._-]+/g, "-")}.conf`;
    downloadTextFile(filename, text + "\n");
    notify(`已导出 ${filename}`);
  });

  function downloadTextFile(filename, content) {
    const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function openNodeDialog(existingNode, prefill = null) {
    const reqSeq = nodeDialogGuard.beginOpen();
    nodeWgInput.classList.remove("is-loading");
    nodeExtraInput.classList.remove("is-loading");
    nodeWgInput.placeholder = "[Interface]\nPrivateKey = ...\n[Peer]\nPublicKey = ...\nEndpoint = ...";
    const isEdit = Boolean(existingNode);
    nodeForm.reset();
    nodeFormError.textContent = "";
    editingNodeHadRelay = Boolean(existingNode?.relay);

    document.getElementById("node-dialog-title").textContent = isEdit ? `节点配置 · ${existingNode.name}` : "新增服务器";
    document.getElementById("node-submit-btn").textContent = isEdit ? "保存" : "创建";
    document.getElementById("node-editing-id").value = isEdit ? existingNode.id : "";

    const idInput = document.getElementById("node-id");
    idInput.value = isEdit ? existingNode.id : (prefill?.id || "");
    idInput.disabled = isEdit;

    document.getElementById("node-name").value = isEdit ? existingNode.name : (prefill?.name || "");
    document.getElementById("node-region").value = isEdit ? (existingNode.regionCode || "JP") : (prefill?.regionCode || "JP");
    document.getElementById("node-label").value = isEdit ? (existingNode.serverLabel || "") : (prefill?.serverLabel || "");
    document.getElementById("node-status").value = isEdit ? (existingNode.status || "online") : "online";
    document.getElementById("node-exit-ip").value = isEdit ? (existingNode.exitIP || "") : (prefill?.exitIP || "");
    const endpointHostEl = document.getElementById("node-endpoint-host");
    const endpointPortEl = document.getElementById("node-endpoint-port");
    endpointHostEl.value = isEdit ? (existingNode.endpointHost || "") : (prefill?.endpointHost || "");
    endpointPortEl.value = isEdit && existingNode.endpointPort ? String(existingNode.endpointPort) : (prefill?.endpointPort ? String(prefill.endpointPort) : "");
    const initialQuotaBytes = isEdit
      ? Number(existingNode.monthlyQuotaBytes || existingNode.monthlyTraffic?.monthlyQuotaBytes || DEFAULT_NODE_MONTHLY_QUOTA_BYTES)
      : DEFAULT_NODE_MONTHLY_QUOTA_BYTES;
    const quotaInputEl = document.getElementById("node-monthly-quota-gb");
    quotaInputEl.value = formatQuotaGBInput(initialQuotaBytes);
    document.getElementById("node-latency").value =
      isEdit && existingNode.latencyMs !== null && existingNode.latencyMs !== undefined && Number(existingNode.latencyMs) >= 0
        ? String(existingNode.latencyMs)
        : "";
    document.getElementById("node-sort").value = isEdit ? String(existingNode.sortOrder ?? 10) : String((state.nodes.length + 1) * 10);

    const relayHostEl = document.getElementById("node-relay-host");
    const relayUserEl = document.getElementById("node-relay-user");
    const relayPortEl = document.getElementById("node-relay-port");
    relayHostEl.value = existingNode?.relay?.host || "";
    relayUserEl.value = existingNode?.relay?.user || "";
    relayPortEl.value = existingNode?.relay?.port ? String(existingNode.relay.port) : "";
    relayDetailsEl.open = Boolean(existingNode?.relay?.host);

    nodeWgInput.value = existingNode?.wireGuardConfig || "";
    nodeExtraInput.value = existingNode?.extraProxiesYAML || "";
    nodeHydratableInputs.forEach((el) => { if (el) el.dataset.dirty = "0"; });
    syncExportWgButton();

    document.getElementById("node-wg-label").textContent = "WireGuard 配置";
    document.getElementById("node-extra-label").textContent = "附加代理 YAML";

    nodeDialog.showModal();

    if (isEdit && state.mode === "live") {
      nodeWgInput.placeholder = "正在加载已保存配置…";
      nodeWgInput.classList.add("is-loading");
      nodeExtraInput.classList.add("is-loading");
      try {
        const res = await apiRequest(`/api/v1/admin/nodes/${encodeURIComponent(existingNode.id)}?includeConfig=1`);
        if (reqSeq !== nodeDialogGuard.seq || !nodeDialog.open) return;
        if (document.getElementById("node-editing-id").value === existingNode.id && res?.node) {
          if (nodeWgInput.dataset.dirty !== "1") {
            nodeWgInput.value = res.node.wireGuardConfig || "";
          }
          if (nodeExtraInput.dataset.dirty !== "1") {
            nodeExtraInput.value = res.node.extraProxiesYAML || "";
          }
          if (res.node.endpointHost && endpointHostEl.dataset.dirty !== "1") {
            endpointHostEl.value = res.node.endpointHost;
          }
          if (res.node.endpointPort && endpointPortEl.dataset.dirty !== "1") {
            endpointPortEl.value = String(res.node.endpointPort);
          }
          if (res.node.monthlyQuotaBytes && quotaInputEl.dataset.dirty !== "1") {
            quotaInputEl.value = formatQuotaGBInput(res.node.monthlyQuotaBytes);
          }
          if (res.node.relay) {
            editingNodeHadRelay = true;
            if (relayHostEl.dataset.dirty !== "1") relayHostEl.value = res.node.relay.host || "";
            if (relayUserEl.dataset.dirty !== "1") relayUserEl.value = res.node.relay.user || "";
            if (relayPortEl.dataset.dirty !== "1") relayPortEl.value = res.node.relay.port ? String(res.node.relay.port) : "";
            relayDetailsEl.open = true;
          }
          syncExportWgButton();
        }
      } catch (_) {
        // Keep form editable even if fetch fails
      } finally {
        if (reqSeq === nodeDialogGuard.seq) {
          nodeWgInput.classList.remove("is-loading");
          nodeExtraInput.classList.remove("is-loading");
          nodeWgInput.placeholder = "[Interface]\nPrivateKey = ...\n[Peer]\nPublicKey = ...\nEndpoint = ...";
        }
      }
    }
  }

  document.getElementById("btn-add-node").addEventListener("click", () => openNodeDialog(null));
  document.getElementById("node-open-deploy-btn").addEventListener("click", () => {
    const editingId = document.getElementById("node-editing-id").value.trim();
    const existing = editingId ? state.nodes.find((n) => n.id === editingId) : null;
    const draft = existing || {
      id: document.getElementById("node-id").value.trim() || `node-${state.nodes.length + 1}`,
      name: document.getElementById("node-name").value.trim() || "新服务器",
      endpointHost: document.getElementById("node-endpoint-host").value.trim(),
      endpointPort: Number(document.getElementById("node-endpoint-port").value) || 51820
    };
    closeDialogSmooth(nodeDialog);
    openDeployDialog(draft, Boolean(existing));
  });

  nodeForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (nodeDialogGuard.isBusy()) return;
    nodeFormError.textContent = "";
    const fd = new FormData(nodeForm);
    const editingId = String(fd.get("editingNodeId") || "").trim();
    const id = String(fd.get("id") || "").trim();
    const name = String(fd.get("name") || "").trim();
    const regionCode = String(fd.get("regionCode") || "JP").trim();
    const serverLabel = String(fd.get("serverLabel") || "").trim();
    const status = String(fd.get("status") || "online").trim();
    const exitIP = String(fd.get("exitIP") || "").trim();
    const endpointHost = String(fd.get("endpointHost") || "").trim();
    const endpointPortRaw = String(fd.get("endpointPort") || "").trim();
    const endpointPort = endpointPortRaw === "" ? null : Number(endpointPortRaw);
    const monthlyQuotaGBRaw = String(fd.get("monthlyQuotaGB") || "").trim();
    const monthlyQuotaGB = monthlyQuotaGBRaw === "" ? 1000 : Number(monthlyQuotaGBRaw);
    const latencyRaw = String(fd.get("latencyMs") || "").trim();
    const latencyMs = latencyRaw === "" ? null : Number(latencyRaw);
    const sortOrder = Number(fd.get("sortOrder") || 10);
    const wireGuardConfig = String(fd.get("wireGuardConfig") || "").trim();
    const extraProxiesYAML = String(fd.get("extraProxiesYAML") || "").trim();
    const relayHost = String(fd.get("relayHost") || "").trim();
    const relayUser = String(fd.get("relayUser") || "").trim();
    const relayPortRaw = String(fd.get("relayPort") || "").trim();
    const relayPort = relayPortRaw ? Number(relayPortRaw) : 22;

    if (!name) {
      nodeFormError.textContent = "请填写节点名称。";
      return;
    }
    if (!Number.isFinite(monthlyQuotaGB) || monthlyQuotaGB < MIN_NODE_MONTHLY_QUOTA_GB || monthlyQuotaGB > MAX_NODE_MONTHLY_QUOTA_GB) {
      nodeFormError.textContent = `月流量上限需在 ${MIN_NODE_MONTHLY_QUOTA_GB} 至 ${MAX_NODE_MONTHLY_QUOTA_GB} GB（100 TB）之间。`;
      return;
    }
    const monthlyQuotaBytes = Math.round(monthlyQuotaGB * 1_000_000_000);
    if ((relayHost && !relayUser) || (!relayHost && relayUser)) {
      nodeFormError.textContent = "SSH 中继需同时填写主机与用户名。";
      return;
    }
    if (!editingId && !wireGuardConfig && !extraProxiesYAML && state.mode !== "demo") {
      nodeFormError.textContent = "请提供 WireGuard 配置或附加代理 YAML。";
      return;
    }

    const relayObj = relayHost && relayUser ? { host: relayHost, user: relayUser, port: relayPort } : null;

    await nodeDialogGuard.run(editingId ? "保存中…" : "创建中…", async (closeIfCurrent) => {
      if (editingId) {
        const payload = {
          name,
          regionCode,
          serverLabel,
          status,
          exitIP,
          endpointHost: endpointHost || null,
          endpointPort,
          monthlyQuotaBytes,
          sortOrder
        };
        if (latencyMs !== null && !Number.isNaN(latencyMs)) payload.latencyMs = latencyMs;
        if (wireGuardConfig) payload.wireGuardConfig = wireGuardConfig;
        if (extraProxiesYAML) payload.extraProxiesYAML = extraProxiesYAML;
        if (relayObj) payload.relay = relayObj;
        else if (editingNodeHadRelay) payload.clearRelay = true;

        let affectedCount = 0;
        if (state.mode === "demo") {
          const target = state.nodes.find((n) => n.id === editingId);
          if (target) {
            const quotaChanged = Number(target.monthlyQuotaBytes || DEFAULT_NODE_MONTHLY_QUOTA_BYTES) !== monthlyQuotaBytes;
            const prevTraffic = getNodeTrafficSummary(target);
            Object.assign(target, {
              name,
              regionCode,
              serverLabel,
              status,
              exitIP,
              endpointHost,
              endpointPort,
              monthlyQuotaBytes,
              monthlyTraffic: buildNodeTrafficSummary(prevTraffic.rxBytes, prevTraffic.txBytes, monthlyQuotaBytes, prevTraffic.periodMonth),
              latencyMs,
              sortOrder,
              relay: relayObj
            });
            if (wireGuardConfig) { target.hasWireGuard = true; target.wireGuardConfig = wireGuardConfig; }
            if (extraProxiesYAML) { target.hasExtraProxies = true; target.extraProxiesYAML = extraProxiesYAML; }
            state.stats = computeDemoStats();
            affectedCount = bumpLocalSyncForNode(editingId);
            const changedFields = quotaChanged ? ["config", "monthlyQuotaBytes"] : ["config"];
            pushDemoAudit("admin.node_updated", "node", target.id, { name, status, monthlyQuotaBytes, changedFields, affectedUsers: affectedCount });
          }
        } else {
          const res = await apiRequest(`/api/v1/admin/nodes/${encodeURIComponent(editingId)}`, {
            method: "PATCH",
            body: payload
          });
          if (res?.node) {
            const idx = state.nodes.findIndex((n) => n.id === editingId);
            if (idx >= 0) {
              const prev = state.nodes[idx];
              const nextTraffic = res.node.monthlyTraffic || buildNodeTrafficSummary(
                prev.monthlyTraffic?.rxBytes || 0,
                prev.monthlyTraffic?.txBytes || 0,
                res.node.monthlyQuotaBytes || monthlyQuotaBytes,
                prev.monthlyTraffic?.periodMonth
              );
              state.nodes[idx] = { ...res.node, monthlyTraffic: nextTraffic };
            }
          }
          const localAffected = bumpLocalSyncForNode(editingId);
          affectedCount = typeof res?.affectedUsers === "number" ? res.affectedUsers : localAffected;
        }
        closeIfCurrent();
        if (state.currentUser) renderAll();
        notify(
          affectedCount > 0
            ? `已保存「${name}」，${affectedCount} 位用户将自动同步`
            : `已保存「${name}」`
        );
      } else {
        const payload = {
          id,
          name,
          regionCode,
          serverLabel,
          exitIP,
          endpointHost: endpointHost || undefined,
          endpointPort,
          monthlyQuotaBytes,
          status,
          latencyMs,
          wireGuardConfig,
          extraProxiesYAML: extraProxiesYAML || null,
          relay: relayObj,
          sortOrder
        };

        if (state.mode === "demo") {
          const newId = id || `${regionCode.toLowerCase()}-${String(Date.now()).slice(-4)}`;
          demoStore.nodes.push({
            id: newId,
            name,
            regionCode,
            serverLabel: serverLabel || name,
            exitIP: exitIP || "172.237.6.124",
            endpointHost: endpointHost || null,
            endpointPort,
            relay: relayObj,
            status,
            latencyMs,
            protocols: wireGuardConfig ? ["WG"] : ["Reality v4"],
            hasWireGuard: Boolean(wireGuardConfig) || !extraProxiesYAML,
            hasExtraProxies: Boolean(extraProxiesYAML),
            wireGuardConfig,
            extraProxiesYAML,
            sortOrder,
            assignedCount: 0,
            monthlyQuotaBytes,
            monthlyTraffic: buildNodeTrafficSummary(0, 0, monthlyQuotaBytes, currentPeriodMonth())
          });
          state.stats = computeDemoStats();
          pushDemoAudit("admin.node_created", "node", newId, { name, regionCode, status, monthlyQuotaBytes });
        } else {
          const res = await apiRequest("/api/v1/admin/nodes", {
            method: "POST",
            body: payload
          });
          if (res?.node) state.nodes.push(res.node);
        }
        closeIfCurrent();
        if (state.currentUser) renderAll();
        notify(`已新增服务器「${name}」`);
      }
    });
  });

  // ================================================================
  // Dialog 3.5: Create / Edit Subscription (Upload / Paste / Remote URL)
  // ================================================================
  const subDialog = document.getElementById("subscription-dialog");
  const subForm = document.getElementById("subscription-form");
  const subFormError = document.getElementById("subscription-form-error");
  const subEditingIdInput = document.getElementById("sub-editing-id");
  const subSourceTypeInput = document.getElementById("sub-source-type");
  const subNameInput = document.getElementById("sub-name");
  const subStatusField = document.getElementById("sub-status-field");
  const subStatusSelect = document.getElementById("sub-status");
  const subUrlField = document.getElementById("sub-url-field");
  const subSourceUrlInput = document.getElementById("sub-source-url");
  const subYamlField = document.getElementById("sub-yaml-field");
  const subYamlLabel = document.getElementById("sub-yaml-label");
  const subYamlMeta = document.getElementById("sub-yaml-meta");
  const subRawYamlInput = document.getElementById("sub-raw-yaml");
  const subYamlFileInput = document.getElementById("sub-yaml-file");
  const subImportFileBtn = document.getElementById("btn-import-sub-file");
  const subIsDefaultInput = document.getElementById("sub-is-default");
  const subUserPicks = document.getElementById("sub-user-picks");

  let subDialogInitialRawYaml = "";
  let subDialogRawYamlLoaded = false;
  let subDialogRawYamlDirty = false;
  let subFormSubmitting = false;
  let activeEditingSubId = "";

  function stripInlineYamlComment(raw) {
    let inSingle = false;
    let inDouble = false;
    let escaped = false;
    for (let i = 0; i < raw.length; i++) {
      const ch = raw[i];
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === "\\" && inDouble) {
        escaped = true;
        continue;
      }
      if (ch === "'" && !inDouble) {
        if (inSingle && raw[i + 1] === "'") {
          i += 1;
          continue;
        }
        inSingle = !inSingle;
        continue;
      }
      if (ch === '"' && !inSingle) {
        inDouble = !inDouble;
        continue;
      }
      if (!inSingle && !inDouble && ch === "#") {
        if (i === 0 || raw[i - 1] === " " || raw[i - 1] === "\t") {
          return raw.slice(0, i);
        }
      }
    }
    return raw;
  }

  function countFlowArrayItems(rawInner) {
    const inner = rawInner.trim();
    if (!inner) return 0;
    let count = 0;
    let hasToken = false;
    let depth = 0;
    let inSingle = false;
    let inDouble = false;
    let escaped = false;
    for (let i = 0; i < inner.length; i++) {
      const ch = inner[i];
      if (escaped) {
        escaped = false;
        hasToken = true;
        continue;
      }
      if (ch === "\\" && inDouble) {
        escaped = true;
        hasToken = true;
        continue;
      }
      if (ch === "'" && !inDouble) {
        if (inSingle && inner[i + 1] === "'") {
          i += 1;
          hasToken = true;
          continue;
        }
        inSingle = !inSingle;
        hasToken = true;
        continue;
      }
      if (ch === '"' && !inSingle) {
        inDouble = !inDouble;
        hasToken = true;
        continue;
      }
      if (inSingle || inDouble) {
        hasToken = true;
        continue;
      }
      if (ch === "{" || ch === "[") {
        depth += 1;
        hasToken = true;
      } else if (ch === "}" || ch === "]") {
        depth = Math.max(0, depth - 1);
        hasToken = true;
      } else if (ch === "," && depth === 0) {
        if (hasToken) {
          count += 1;
          hasToken = false;
        }
      } else if (!/\s/.test(ch)) {
        hasToken = true;
      }
    }
    if (hasToken) count += 1;
    return count;
  }

  function estimateClashYamlCounts(raw) {
    const text = String(raw || "").replace(/^\uFEFF/, "");
    const bytes = new TextEncoder().encode(text).byteLength;
    let section = null;
    let itemIndent = null;
    let proxyCount = 0;
    let groupCount = 0;
    let ruleCount = 0;
    for (const rawLine of text.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n")) {
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      if (trimmed === "---" || trimmed === "...") {
        section = null;
        itemIndent = null;
        continue;
      }
      let indent = 0;
      while (indent < rawLine.length && (rawLine[indent] === " " || rawLine[indent] === "\t")) {
        indent += rawLine[indent] === "\t" ? 2 : 1;
      }
      const isSeq =
        trimmed === "-" ||
        trimmed.startsWith("- ") ||
        trimmed.startsWith("-\t") ||
        /^-\s*[\{\["']/.test(trimmed);
      if (indent === 0 && !isSeq) {
        const idx = rawLine.indexOf(":");
        if (idx > 0) {
          const k = rawLine.slice(0, idx).trim().replace(/^["']|["']$/g, "").toLowerCase();
          const rest = stripInlineYamlComment(rawLine.slice(idx + 1)).trim();
          itemIndent = null;
          if (k === "proxies") {
            section = "proxies";
            if (rest.startsWith("[") && rest.endsWith("]")) {
              proxyCount += countFlowArrayItems(rest.slice(1, -1));
              section = null;
            }
          } else if (k === "proxy-groups") {
            section = "proxy-groups";
            if (rest.startsWith("[") && rest.endsWith("]")) {
              groupCount += countFlowArrayItems(rest.slice(1, -1));
              section = null;
            }
          } else if (k === "rules") {
            section = "rules";
            if (rest.startsWith("[") && rest.endsWith("]")) {
              ruleCount += countFlowArrayItems(rest.slice(1, -1));
              section = null;
            }
          } else {
            section = null;
          }
          continue;
        }
      }
      if (section && isSeq) {
        if (itemIndent === null || indent < itemIndent) itemIndent = indent;
        if (indent === itemIndent) {
          if (section === "proxies") proxyCount += 1;
          else if (section === "proxy-groups") groupCount += 1;
          else if (section === "rules") ruleCount += 1;
        }
      }
    }
    return { bytes, proxyCount, groupCount, ruleCount };
  }

  function updateSubYamlMeta() {
    if (!subYamlMeta || !subRawYamlInput) return;
    const text = subRawYamlInput.value;
    if (!text.trim()) {
      subYamlMeta.textContent = "";
      return;
    }
    const info = estimateClashYamlCounts(text);
    const sizeText = formatBytes(info.bytes);
    subYamlMeta.textContent = info.bytes > MAX_SUBSCRIPTION_YAML_BYTES
      ? `${sizeText}（超出 4 MB 上限）`
      : `${sizeText} · ${info.proxyCount} 节点 · ${info.groupCount} 组 · ${info.ruleCount} 规则`;
  }

  function applySubSourceMode(mode, isEdit) {
    const safeMode = (mode === "paste" || mode === "url") ? mode : "upload";
    if (subSourceTypeInput) subSourceTypeInput.value = safeMode;
    document.querySelectorAll("[data-sub-source]").forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.dataset.subSource === safeMode));
    });
    if (subUrlField) subUrlField.hidden = safeMode !== "url";
    if (subYamlField) subYamlField.hidden = safeMode === "url" && !isEdit;
    if (subImportFileBtn) subImportFileBtn.hidden = safeMode !== "upload";
    if (subYamlLabel) {
      subYamlLabel.textContent = safeMode === "url"
        ? "当前缓存 YAML（可只读查看或手动覆盖）"
        : "Clash YAML 内容";
    }
  }

  document.querySelectorAll("[data-sub-source]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const isEdit = Boolean(activeEditingSubId || subEditingIdInput?.value.trim());
      applySubSourceMode(btn.dataset.subSource, isEdit);
    });
  });

  const debouncedSubYamlMeta = debounce(updateSubYamlMeta, 150);
  subRawYamlInput?.addEventListener("input", () => {
    subDialogRawYamlDirty = true;
    debouncedSubYamlMeta();
  });

  subImportFileBtn?.addEventListener("click", () => {
    if (!subYamlFileInput) return;
    subYamlFileInput.value = "";
    subYamlFileInput.click();
  });

  subYamlFileInput?.addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > MAX_SUBSCRIPTION_YAML_BYTES) {
      subFormError.textContent = "YAML 文件超过 4 MB 上限，请精简后重试。";
      return;
    }
    try {
      const content = (await file.text()).replace(/^\uFEFF/, "");
      if (!content.trim()) {
        subFormError.textContent = "所选文件内容为空。";
        return;
      }
      subFormError.textContent = "";
      subRawYamlInput.value = content;
      subDialogRawYamlDirty = true;
      if (subNameInput && !subNameInput.value.trim()) {
        subNameInput.value = file.name.replace(/\.(ya?ml|txt)$/i, "");
      }
      updateSubYamlMeta();
      notify(`已载入 ${file.name}`);
    } catch (_) {
      subFormError.textContent = "读取 YAML 文件失败。";
    }
  });

  document.getElementById("btn-sub-pick-all")?.addEventListener("click", () => {
    subUserPicks?.querySelectorAll('input[type="checkbox"]').forEach((cb) => { cb.checked = true; });
  });

  document.getElementById("btn-sub-pick-none")?.addEventListener("click", () => {
    subUserPicks?.querySelectorAll('input[type="checkbox"]').forEach((cb) => { cb.checked = false; });
  });

  subDialog?.addEventListener("close", () => {
    activeEditingSubId = "";
    if (subEditingIdInput) subEditingIdInput.value = "";
    subDialogInitialRawYaml = "";
    subDialogRawYamlLoaded = false;
    subDialogRawYamlDirty = false;
  });

  async function openSubscriptionDialog(existingSub) {
    if (!subDialog || !subForm || subFormSubmitting) return;
    if (subDialog.hasAttribute("data-closing")) {
      subDialog.removeAttribute("data-closing");
      if (subDialog.open) subDialog.close();
    }
    const isEdit = Boolean(existingSub);
    subForm.reset();
    subFormError.textContent = "";

    document.getElementById("subscription-dialog-title").textContent = isEdit
      ? `编辑订阅 · ${existingSub.name}`
      : "新增订阅";
    document.getElementById("subscription-submit-btn").textContent = isEdit ? "保存" : "导入并保存";
    activeEditingSubId = isEdit ? String(existingSub.id) : "";
    subEditingIdInput.value = activeEditingSubId;
    subNameInput.value = isEdit ? existingSub.name : "";
    subStatusField.hidden = !isEdit;
    subStatusSelect.value = isEdit ? (existingSub.status || "active") : "active";
    subSourceUrlInput.value = isEdit ? (existingSub.sourceUrl || "") : "";
    subRawYamlInput.value = isEdit ? (existingSub.rawYaml || "") : "";
    subIsDefaultInput.checked = isEdit ? Boolean(existingSub.isDefault) : false;

    subDialogInitialRawYaml = isEdit ? (existingSub.rawYaml || "") : "";
    subDialogRawYamlLoaded = !isEdit || state.mode !== "live" || Boolean(existingSub.rawYaml);
    subDialogRawYamlDirty = false;

    applySubSourceMode(isEdit ? (existingSub.sourceType || "upload") : "upload", isEdit);
    updateSubYamlMeta();

    const selectedUsers = new Set(isEdit ? (existingSub.assignedUserIds || []) : []);
    subUserPicks.innerHTML = state.accounts.length
      ? state.accounts.map((acc) => `
          <label class="node-pick">
            <input type="checkbox" name="assignedUserIds" value="${escapeHtml(acc.id)}" ${selectedUsers.has(acc.id) ? "checked" : ""} />
            ${renderUserAvatar(acc.avatarId, acc.username, { size: "sm" })}
            <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(acc.username)}</span>
            <span style="margin-left:auto;font-size:var(--type-caption);color:var(--lg-subtle);flex-shrink:0;">${escapeHtml(acc.role || "成员")}</span>
          </label>
        `).join("")
      : '<div style="font-size:var(--type-meta);color:var(--lg-subtle);padding:6px 2px;">暂无用户，可先创建订阅后再分配。</div>';

    subDialog.showModal();

    if (isEdit && state.mode === "live") {
      subRawYamlInput.classList.add("is-loading");
      subRawYamlInput.placeholder = "正在加载已保存的 Clash YAML…";
      try {
        const res = await apiRequest(`/api/v1/admin/subscriptions/${encodeURIComponent(existingSub.id)}`);
        if ((activeEditingSubId || subEditingIdInput.value) === String(existingSub.id) && res?.subscription) {
          const loadedYaml = res.subscription.rawYaml || "";
          subDialogInitialRawYaml = loadedYaml;
          subDialogRawYamlLoaded = true;
          if (!subDialogRawYamlDirty) {
            subRawYamlInput.value = loadedYaml;
            updateSubYamlMeta();
          }
          if (res.subscription.sourceUrl && (!subSourceUrlInput.value.trim() || subSourceUrlInput.value === (existingSub.sourceUrl || ""))) {
            subSourceUrlInput.value = res.subscription.sourceUrl;
          }
        }
      } catch (_) {
        // Keep editable even if detail fetch fails
      } finally {
        subRawYamlInput.classList.remove("is-loading");
        subRawYamlInput.placeholder = "proxies:\n  - name: Tokyo\n    ...";
      }
    }
  }

  document.getElementById("btn-add-subscription")?.addEventListener("click", () => openSubscriptionDialog(null));

  subForm?.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (subFormSubmitting) return;
    subFormSubmitting = true;
    const submitBtn = document.getElementById("subscription-submit-btn");

    try {
      subFormError.textContent = "";
      const fd = new FormData(subForm);
      const editingId = activeEditingSubId || String(fd.get("editingSubId") || "").trim();
      const name = String(fd.get("name") || "").trim();
      const sourceType = String(fd.get("sourceType") || "upload").trim();
      const sourceUrl = String(fd.get("sourceUrl") || "").trim();
      const rawYaml = String(fd.get("rawYaml") || "");
      const status = String(fd.get("status") || "active").trim();
      const isDefault = subIsDefaultInput.checked;
      const assignedUserIds = fd.getAll("assignedUserIds").map(String);

      if (!name) {
        subFormError.textContent = "请填写订阅名称。";
        return;
      }
      if (sourceType === "url") {
        if (!/^https?:\/\/\S+$/i.test(sourceUrl)) {
          subFormError.textContent = "请填写有效的 http:// 或 https:// 远程订阅地址。";
          return;
        }
      } else if (!editingId && !rawYaml.trim()) {
        subFormError.textContent = "请上传或粘贴 Clash YAML 订阅内容。";
        return;
      }

      const rawYamlModified = editingId
        ? Boolean(
            rawYaml.trim() &&
            subDialogRawYamlDirty &&
            (!subDialogRawYamlLoaded || rawYaml !== subDialogInitialRawYaml)
          )
        : sourceType !== "url" && Boolean(rawYaml.trim());

      if (rawYamlModified) {
        const bytes = new TextEncoder().encode(rawYaml).byteLength;
        if (bytes > MAX_SUBSCRIPTION_YAML_BYTES) {
          subFormError.textContent = "Clash YAML 内容超过 4 MB 上限。";
          return;
        }
      }

      const existingTarget = editingId ? state.subscriptions.find((s) => s.id === editingId) : null;
      const willFetchRemote = sourceType === "url" && (
        !editingId ||
        (!rawYamlModified && (
          !existingTarget ||
          existingTarget.sourceType !== "url" ||
          (existingTarget.sourceUrl || "") !== sourceUrl
        ))
      );

      setButtonLoading(
        submitBtn,
        true,
        willFetchRemote ? "拉取保存中…" : editingId ? "保存中…" : "导入中…"
      );

      if (editingId) {
        const payload = {
          name,
          status,
          isDefault,
          sourceType,
          assignedUserIds
        };
        if (sourceType === "url") {
          payload.sourceUrl = sourceUrl;
        }
        if (rawYamlModified) {
          payload.rawYaml = rawYaml;
        }

        let affectedUsers = 0;
        if (state.mode === "demo") {
          const dupUrl = sourceType === "url"
            ? state.subscriptions.find(
                (s) => s.id !== editingId && s.sourceType === "url" && (s.sourceUrl || "").trim() === sourceUrl
              )
            : null;
          if (dupUrl) {
            subFormError.textContent = `该远程订阅地址已被其他订阅使用（${dupUrl.name}）`;
            return;
          }
          const idx = state.subscriptions.findIndex((s) => s.id === editingId);
          if (idx >= 0) {
            const target = state.subscriptions[idx];
            const wasUrl = target.sourceType === "url";
            const counts = rawYamlModified ? estimateClashYamlCounts(rawYaml) : null;
            Object.assign(target, {
              name,
              status,
              isDefault,
              sourceType,
              sourceUrl: sourceType === "url" ? sourceUrl : null,
              assignedUserIds,
              assignedCount: assignedUserIds.length,
              updatedAt: new Date().toISOString()
            });
            if (wasUrl && sourceType !== "url") {
              target.uploadBytes = 0;
              target.downloadBytes = 0;
              target.totalBytes = 0;
              target.expireAt = null;
              target.lastFetchedAt = null;
            }
            if (counts) {
              target.rawYaml = rawYaml;
              target.proxyCount = counts.proxyCount;
              target.groupCount = counts.groupCount;
              target.ruleCount = counts.ruleCount;
            }
            state.subscriptions[idx] = target;
            syncLocalAccountBindingsFromSub(target);
            affectedUsers = assignedUserIds.length;
            pushDemoAudit("admin.subscription_updated", "subscription", target.id, {
              name,
              status,
              changedFields: ["name", "assignedUserIds"],
              affectedUsers
            });
          }
        } else {
          const res = await apiRequest(`/api/v1/admin/subscriptions/${encodeURIComponent(editingId)}`, {
            method: "PATCH",
            body: payload
          });
          if (res?.subscription) {
            const idx = state.subscriptions.findIndex(
              (s) => s.id === editingId || s.id === res.subscription.id
            );
            if (idx >= 0) {
              state.subscriptions[idx] = res.subscription;
            }
            syncLocalAccountBindingsFromSub(res.subscription);
          }
          affectedUsers = Number(res?.affectedUsers || 0);
        }
        state.subNodesCache.delete(editingId);
        state.subProbeResults.delete(editingId);
        closeDialogSmooth(subDialog);
        renderAll();
        notify(
          affectedUsers > 0
            ? `已保存订阅「${name}」，${affectedUsers} 位用户将自动同步`
            : `已保存订阅「${name}」`
        );
      } else {
        const payload = {
          name,
          sourceType,
          isDefault,
          assignedUserIds
        };
        if (sourceType === "url") {
          payload.sourceUrl = sourceUrl;
        } else {
          payload.rawYaml = rawYaml;
        }

        if (state.mode === "demo") {
          const dup = sourceType === "url"
            ? state.subscriptions.find(
                (s) => s.sourceType === "url" && (s.sourceUrl || "").trim() === sourceUrl
              )
            : state.subscriptions.find(
                (s) => (s.name || "").trim().toLowerCase() === name.toLowerCase() && (s.rawYaml || "") === rawYaml
              );
          if (dup) {
            subFormError.textContent = sourceType === "url"
              ? `该远程订阅地址已存在（${dup.name}），请直接编辑或刷新原订阅`
              : `已存在同名且内容相同的订阅（${dup.name}），请直接编辑原订阅`;
            return;
          }
          const nowIso = new Date().toISOString();
          const demoYaml = rawYaml.trim() || "proxies:\n  - name: Remote-01\n    type: vless\n    server: 198.51.100.22\n    port: 443\nproxy-groups:\n  - name: Proxies\n    type: select\n    proxies: [Remote-01]\nrules:\n  - MATCH,Proxies\n";
          const counts = estimateClashYamlCounts(demoYaml);
          const created = {
            id: `sub_demo_${Date.now().toString(36)}`,
            name,
            sourceType,
            sourceUrl: sourceType === "url" ? sourceUrl : null,
            rawYaml: demoYaml,
            proxyCount: counts.proxyCount,
            groupCount: counts.groupCount,
            ruleCount: counts.ruleCount,
            uploadBytes: 0,
            downloadBytes: 0,
            totalBytes: 0,
            expireAt: null,
            status: "active",
            isDefault,
            lastFetchedAt: sourceType === "url" ? nowIso : null,
            contentHash: "demo-" + Date.now().toString(16),
            assignedUserIds,
            assignedCount: assignedUserIds.length,
            createdAt: nowIso,
            updatedAt: nowIso
          };
          demoStore.subscriptions = demoStore.subscriptions || [];
          demoStore.subscriptions.unshift(created);
          state.subscriptions = demoStore.subscriptions;
          syncLocalAccountBindingsFromSub(created);
          pushDemoAudit("admin.subscription_created", "subscription", created.id, {
            name,
            sourceType,
            proxyCount: counts.proxyCount,
            assignedCount: assignedUserIds.length
          });
        } else {
          const res = await apiRequest("/api/v1/admin/subscriptions", {
            method: "POST",
            body: payload
          });
          if (res?.subscription) {
            const existingIdx = state.subscriptions.findIndex((s) => s.id === res.subscription.id);
            if (existingIdx >= 0) {
              state.subscriptions[existingIdx] = res.subscription;
            } else {
              state.subscriptions.unshift(res.subscription);
            }
            syncLocalAccountBindingsFromSub(res.subscription);
          }
        }
        closeDialogSmooth(subDialog);
        renderAll();
        notify(`已新增订阅「${name}」`);
      }
    } catch (err) {
      if (err?.status === 409) {
        subFormError.textContent = err.message || "订阅名称或来源已存在冲突，请更换名称或编辑现有订阅。";
      } else {
        subFormError.textContent = err?.message || "保存订阅失败";
      }
    } finally {
      subFormSubmitting = false;
      setButtonLoading(submitBtn, false);
    }
  });

  // ================================================================
  // Admin Sessions & Hot Cache Controls
  // ================================================================
  async function loadAdminOps(silent = true) {
    const reqSeq = ++adminOpsReqSeq;
    if (state.mode === "demo") {
      state.adminSessions = [
        {
          id: "demo-sess-current",
          adminUsername: state.currentUser?.username || "winjay",
          adminEmail: state.currentUser?.email || "winjay@ygvpn.example",
          ipAddress: "127.0.0.1",
          userAgent: "Chrome / macOS",
          lastSeenAt: new Date().toISOString(),
          isCurrent: true
        }
      ];
      state.cacheStats = {
        totalEntries: 3,
        activeEntries: 3,
        expiredEntries: 0,
        activeAdminSessions: 1,
        namespaces: [
          { namespace: "bootstrap", total: 1, active: 1, expired: 0 },
          { namespace: "client_sync", total: 2, active: 2, expired: 0 }
        ]
      };
      renderAdminSessions();
      renderCacheStats();
      return true;
    }
    const sessBtn = document.getElementById("btn-refresh-sessions");
    const cacheBtn = document.getElementById("btn-refresh-cache");
    const sessList = document.getElementById("sessions-list");
    const cacheList = document.getElementById("cache-stats-list");
    if (!state.adminSessions.length && sessList) sessList.innerHTML = skeletonHTML(2);
    if (!state.cacheStats && cacheList) cacheList.innerHTML = skeletonHTML(2);
    if (!silent) {
      setButtonLoading(sessBtn, true, "刷新中…");
      setButtonLoading(cacheBtn, true, "刷新中…");
    }
    try {
      const [sessRes, cacheRes] = await Promise.all([
        apiRequest("/api/v1/admin/sessions", { silentAuth: silent }),
        apiRequest("/api/v1/admin/cache/stats", { silentAuth: silent })
      ]);
      if (reqSeq !== adminOpsReqSeq) return;
      state.adminSessions = Array.isArray(sessRes?.sessions) ? sessRes.sessions : [];
      state.cacheStats = cacheRes || null;
      renderAdminSessions();
      renderCacheStats();
      return true;
    } catch (err) {
      if (reqSeq !== adminOpsReqSeq) return;
      if (!silent && err.status !== 401) notify(err.message || "加载会话与缓存失败");
    } finally {
      if (reqSeq === adminOpsReqSeq) {
        setButtonLoading(sessBtn, false);
        setButtonLoading(cacheBtn, false);
      }
    }
  }

  function shortUA(ua) {
    const s = String(ua || "").trim();
    if (!s) return "未知浏览器";
    if (s.includes("Edg/")) return "Edge";
    if (s.includes("Chrome/")) return "Chrome";
    if (s.includes("Firefox/")) return "Firefox";
    if (s.includes("Safari/")) return "Safari";
    return s.slice(0, 32);
  }

  function renderAdminSessions() {
    const container = document.getElementById("sessions-list");
    if (!container) return;
    if (!state.adminSessions.length) {
      container.innerHTML = `<div class="empty-state">暂无在线会话</div>`;
      return;
    }
    container.innerHTML = state.adminSessions.map((s) => `
      <div class="session-row">
        <div class="session-meta">
          <div class="user-name">
            <span>${escapeHtml(s.adminUsername || "admin")}</span>
            ${s.isCurrent ? '<span class="role-chip admin">当前</span>' : ""}
            <span class="role-chip mono">${escapeHtml(s.ipAddress || "-")}</span>
          </div>
          <div class="session-sub" title="${escapeHtml(s.userAgent || "")}">
            ${escapeHtml(shortUA(s.userAgent))} · 活跃 ${escapeHtml(formatRelativeTime(s.lastSeenAt))}
          </div>
        </div>
        <button type="button" class="lg-button" data-size="sm" data-destructive="true" data-kick-session="${escapeHtml(s.id)}">${s.isCurrent ? "退出" : "踢出"}</button>
      </div>
    `).join("");

    container.querySelectorAll("[data-kick-session]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const sess = state.adminSessions.find((x) => x.id === btn.dataset.kickSession);
        if (!sess) return;
        openConfirmDialog({
          title: sess.isCurrent ? "退出当前会话" : `踢出 ${sess.adminUsername} 的会话`,
          message: sess.isCurrent ? "将立即吊销当前登录态并返回登录页。" : `吊销来自 ${sess.ipAddress || "未知 IP"} 的登录会话？`,
          note: "",
          confirmText: sess.isCurrent ? "退出" : "踢出",
          onConfirm: async () => {
            if (state.mode === "demo") {
              state.adminSessions = state.adminSessions.filter((x) => x.id !== sess.id);
              renderAdminSessions();
              notify("已移除会话");
              return;
            }
            await apiRequest(`/api/v1/admin/sessions/${encodeURIComponent(sess.id)}`, { method: "DELETE" });
            if (sess.isCurrent) {
              clearSessionAndReturnToLogin("");
              return;
            }
            await loadAdminOps(true);
            notify("已踢出该会话");
          }
        });
      });
    });
  }

  function renderCacheStats() {
    const container = document.getElementById("cache-stats-list");
    const summaryEl = document.getElementById("cache-summary-text");
    if (!container || !summaryEl) return;
    const st = state.cacheStats;
    if (!st) {
      container.innerHTML = `<div class="empty-state">加载中…</div>`;
      summaryEl.textContent = "";
      return;
    }
    const list = Array.isArray(st.namespaces) ? st.namespaces : [];
    if (!list.length) {
      container.innerHTML = `<div class="empty-state">当前无缓存条目</div>`;
    } else {
      container.innerHTML = list.map((ns) => `
        <div class="cache-row">
          <div class="session-meta">
            <div class="user-name mono">${escapeHtml(ns.namespace)}</div>
            <div class="session-sub">有效 ${ns.active} · 过期 ${ns.expired}</div>
          </div>
          <button type="button" class="lg-button" data-size="sm" data-variant="ghost" data-purge-ns="${escapeHtml(ns.namespace)}">清理</button>
        </div>
      `).join("");

      container.querySelectorAll("[data-purge-ns]").forEach((btn) => {
        btn.addEventListener("click", () => purgeCache(btn.dataset.purgeNs, btn));
      });
    }
    summaryEl.textContent = `有效 ${st.activeEntries ?? 0} · 过期 ${st.expiredEntries ?? 0} · 会话 ${st.activeAdminSessions ?? state.adminSessions.length}`;
  }

  async function purgeCache(namespace = "", triggerBtn = null) {
    if (state.mode === "demo") {
      if (state.cacheStats) {
        state.cacheStats.namespaces = namespace
          ? state.cacheStats.namespaces.filter((x) => x.namespace !== namespace)
          : [];
        state.cacheStats.activeEntries = state.cacheStats.namespaces.reduce((s, x) => s + x.active, 0);
        state.cacheStats.totalEntries = state.cacheStats.activeEntries;
      }
      renderCacheStats();
      notify(namespace ? `已清理 ${namespace} 缓存` : "已清空全部缓存");
      return;
    }
    const purgeBtn = triggerBtn || (!namespace ? document.getElementById("btn-purge-cache") : null);
    if (purgeBtn) setButtonLoading(purgeBtn, true, "清理中…");
    try {
      const qs = namespace ? `?namespace=${encodeURIComponent(namespace)}` : "";
      const res = await apiRequest(`/api/v1/admin/cache${qs}`, { method: "DELETE" });
      await loadAdminOps(true);
      notify(`已清理 ${res?.deleted ?? 0} 条缓存`);
    } catch (err) {
      if (err.status !== 401) notify(err.message || "清理缓存失败");
    } finally {
      if (purgeBtn) setButtonLoading(purgeBtn, false);
    }
  }

  document.getElementById("btn-refresh-sessions").addEventListener("click", () => loadAdminOps(false));
  document.getElementById("btn-refresh-cache").addEventListener("click", () => loadAdminOps(false));
  document.getElementById("btn-purge-cache").addEventListener("click", (e) => purgeCache("", e.currentTarget));

  // ================================================================
  // Dialog 7: Server Bootstrap Deploy Script Generator
  // ================================================================
  const deployDialog = document.getElementById("deploy-dialog");
  const deployNameEl = document.getElementById("deploy-name");
  const deployRegionEl = document.getElementById("deploy-region");
  const deployLabelEl = document.getElementById("deploy-label");
  const deployNodeIdEl = document.getElementById("deploy-node-id");
  const deployPortEl = document.getElementById("deploy-port");
  const deploySubnetEl = document.getElementById("deploy-subnet");
  const deployHostEl = document.getElementById("deploy-host");
  const deployScriptOut = document.getElementById("deploy-script-output");
  const deployFilenameEl = document.getElementById("deploy-script-filename");
  const deployEnrollBadge = document.getElementById("deploy-enroll-badge");
  const issueEnrollBtn = document.getElementById("btn-issue-enroll");
  let activeDeployStoredNodeId = null;
  let deployRefreshTimer = null;

  deployDialog.addEventListener("close", () => {
    clearTimeout(deployRefreshTimer);
    deployScriptReqSeq += 1;
    enrollIssueSeq += 1;
    deployScriptOut.classList.remove("is-loading");
    setButtonLoading(issueEnrollBtn, false);
  });

  function buildDemoDeployPlaceholder({ nodeId, name, port, subnetPrefix, endpointHost }, withEnroll = false) {
    const safeId = String(nodeId || "yg-node").replace(/[^a-zA-Z0-9._-]+/g, "") || "yg-node";
    return [
      "#!/usr/bin/env bash",
      `# [演示模式占位脚本] ${name || safeId} (${safeId})`,
      `# 参数：UDP ${port} · 网段 ${subnetPrefix}.0/24 · Endpoint ${endpointHost || "自动探测公网 IP"}`,
      "# 正式环境由控制面后端统一下发 Ubuntu 24.04 WireGuard 部署脚本（单一权威来源）。",
      withEnroll
        ? "# [演示模式] 已模拟嵌入 10 分钟一次性自动注册回调（/api/v1/nodes/register）。"
        : "# 可点击「生成自动注册脚本」签发 10 分钟一次性自动注册令牌。",
      'echo "Demo placeholder: connect to live control plane for full deploy script."'
    ].join("\n") + "\n";
  }

  async function refreshDeployScript() {
    const nodeId = deployNodeIdEl.value.trim() || "sg-01";
    const name = deployNameEl.value.trim() || "新服务器";
    const port = Number(deployPortEl.value) || 51820;
    const subnetPrefix = deploySubnetEl.value.trim() || "10.66.68";
    const endpointHost = deployHostEl.value.trim();
    const safeName = `yg-vpn-deploy-${nodeId.replace(/[^a-zA-Z0-9._-]+/g, "") || "node"}.sh`;
    deployFilenameEl.textContent = safeName;

    const reqSeq = ++deployScriptReqSeq;
    if (state.mode !== "live") {
      deployScriptOut.classList.remove("is-loading");
      deployScriptOut.value = buildDemoDeployPlaceholder({ nodeId, name, port, subnetPrefix, endpointHost });
      return;
    }

    deployScriptOut.classList.add("is-loading");
    try {
      let path;
      if (activeDeployStoredNodeId) {
        const qs = new URLSearchParams({
          port: String(port),
          subnetPrefix,
          endpointHost
        });
        path = `/api/v1/admin/nodes/${encodeURIComponent(activeDeployStoredNodeId)}/deploy-script?${qs}`;
      } else {
        const qs = new URLSearchParams({
          id: nodeId,
          name,
          port: String(port),
          subnetPrefix,
          endpointHost
        });
        path = `/api/v1/admin/nodes/deploy-template?${qs}`;
      }
      const res = await apiRequest(path);
      if (reqSeq !== deployScriptReqSeq || !deployDialog.open) return;
      if (res?.script) {
        deployFilenameEl.textContent = res.filename || safeName;
        deployScriptOut.value = res.script;
      }
    } catch (err) {
      if (reqSeq !== deployScriptReqSeq || !deployDialog.open) return;
      deployScriptOut.value = `# 获取部署脚本失败：${err?.message || "请稍后重试"}\n`;
      if (err?.status !== 401) notify(err?.message || "获取部署脚本失败");
    } finally {
      if (reqSeq === deployScriptReqSeq) {
        deployScriptOut.classList.remove("is-loading");
      }
    }
  }

  function scheduleRefreshDeployScript() {
    clearTimeout(deployRefreshTimer);
    deployRefreshTimer = setTimeout(() => {
      if (deployDialog.open) refreshDeployScript();
    }, 250);
  }

  function openDeployDialog(node = null, isStoredNode = Boolean(node)) {
    if (deployDialog.hasAttribute("data-closing")) {
      deployDialog.removeAttribute("data-closing");
      if (deployDialog.open) deployDialog.close();
    }
    clearTimeout(deployRefreshTimer);
    enrollIssueSeq += 1;
    setButtonLoading(issueEnrollBtn, false);
    activeDeployStoredNodeId = isStoredNode && node?.id ? node.id : null;
    const nextIdx = state.nodes.length + 1;
    const defaultPrefix = `10.66.${66 + nextIdx}`;
    deployNameEl.value = node?.name || `节点 ${nextIdx}`;
    deployRegionEl.value = node?.regionCode && deployRegionEl.querySelector(`option[value="${cssEscape(node.regionCode)}"]`) ? node.regionCode : "SG";
    deployLabelEl.value = node?.serverLabel || (node ? "" : "新加坡");
    deployNodeIdEl.value = node?.id || `server-${String(nextIdx).padStart(2, "0")}`;
    deployPortEl.value = String(node?.endpointPort || 51820);
    deploySubnetEl.value = isStoredNode ? "10.66.66" : defaultPrefix;
    deployHostEl.value = node?.endpointHost || node?.exitIP || "";
    deployEnrollBadge.hidden = true;
    document.getElementById("deploy-dialog-title").textContent = node?.name
      ? `部署脚本 · ${node.name}`
      : "新服务器部署脚本";
    deployDialog.showModal();
    refreshDeployScript();
  }

  document.getElementById("btn-open-deploy").addEventListener("click", () => openDeployDialog(null, false));
  document.getElementById("btn-probe-all-nodes")?.addEventListener("click", () => probeAllVisibleNodes());
  [deployNameEl, deployRegionEl, deployLabelEl, deployNodeIdEl, deployPortEl, deploySubnetEl, deployHostEl].forEach((el) => {
    el.addEventListener("input", () => {
      deployEnrollBadge.hidden = true;
      scheduleRefreshDeployScript();
    });
  });

  issueEnrollBtn.addEventListener("click", async () => {
    if (issueEnrollBtn.dataset.loading === "true") return;
    clearTimeout(deployRefreshTimer);
    const reqSeq = ++deployScriptReqSeq;
    const enrollSeq = ++enrollIssueSeq;
    const body = {
      id: deployNodeIdEl.value.trim(),
      name: deployNameEl.value.trim() || "新服务器",
      regionCode: deployRegionEl.value,
      serverLabel: deployLabelEl.value.trim(),
      port: Number(deployPortEl.value) || 51820,
      subnetPrefix: deploySubnetEl.value.trim() || "10.66.68",
      endpointHost: deployHostEl.value.trim(),
      sortOrder: (state.nodes.length + 1) * 10
    };
    if (state.mode === "demo") {
      deployScriptOut.classList.remove("is-loading");
      deployScriptOut.value = buildDemoDeployPlaceholder({
        nodeId: body.id || "sg-01",
        name: body.name,
        port: body.port,
        subnetPrefix: body.subnetPrefix,
        endpointHost: body.endpointHost
      }, true);
      deployEnrollBadge.hidden = false;
      notify("已生成自动注册脚本（演示）");
      return;
    }
    setButtonLoading(issueEnrollBtn, true, "生成中…");
    deployScriptOut.classList.add("is-loading");
    try {
      const res = await apiRequest("/api/v1/admin/nodes/enroll-token", {
        method: "POST",
        body
      });
      if (reqSeq !== deployScriptReqSeq || !deployDialog.open) return;
      if (res?.script) {
        deployNodeIdEl.value = res.nodeId || deployNodeIdEl.value;
        deployFilenameEl.textContent = res.filename || deployFilenameEl.textContent;
        deployScriptOut.value = res.script;
        deployEnrollBadge.hidden = false;
        notify("已签发 10 分钟一次性自动注册脚本");
      }
    } catch (err) {
      if (reqSeq !== deployScriptReqSeq || !deployDialog.open) return;
      if (err.status !== 401) notify(err.message || "签发自动注册脚本失败");
    } finally {
      if (reqSeq === deployScriptReqSeq) {
        deployScriptOut.classList.remove("is-loading");
      }
      if (enrollSeq === enrollIssueSeq) {
        setButtonLoading(issueEnrollBtn, false);
      }
    }
  });

  document.getElementById("btn-copy-deploy").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(deployScriptOut.value);
      notify("已复制部署脚本");
    } catch (_) {
      deployScriptOut.select();
      notify("请手动复制脚本");
    }
  });

  document.getElementById("btn-download-deploy").addEventListener("click", () => {
    downloadTextFile(deployFilenameEl.textContent || "yg-vpn-deploy.sh", deployScriptOut.value);
    notify(`已下载 ${deployFilenameEl.textContent}`);
  });

  document.getElementById("btn-deploy-to-add").addEventListener("click", () => {
    const prefill = {
      id: deployNodeIdEl.value.trim(),
      name: deployNameEl.value.trim(),
      regionCode: deployRegionEl.value,
      serverLabel: deployLabelEl.value.trim(),
      endpointHost: deployHostEl.value.trim(),
      endpointPort: Number(deployPortEl.value) || 51820
    };
    closeDialogSmooth(deployDialog);
    openNodeDialog(null, prefill);
  });

  async function deleteNode(node) {
    if (state.mode === "demo") {
      demoStore.nodes = demoStore.nodes.filter((n) => n.id !== node.id);
      state.nodes = demoStore.nodes;
      for (const acc of demoStore.accounts) {
        acc.nodeIds = acc.nodeIds.filter((nid) => nid !== node.id);
      }
      state.stats = computeDemoStats();
      pushDemoAudit("admin.node_deleted", "node", node.id, { name: node.name });
    } else {
      await apiRequest(`/api/v1/admin/nodes/${encodeURIComponent(node.id)}`, { method: "DELETE" });
      state.nodes = state.nodes.filter((n) => n.id !== node.id);
      for (const acc of state.accounts) {
        acc.nodeIds = (acc.nodeIds || []).filter((nid) => nid !== node.id);
      }
    }
    renderAll();
    notify(`已删除节点「${node.name}」`);
  }

  // ================================================================
  // Dialog 4: Destructive Confirmation (Safe Focus on Cancel)
  // ================================================================
  const confirmDialog = document.getElementById("confirm-dialog");
  const confirmCancelBtn = document.getElementById("confirm-cancel-btn");
  const confirmOkBtn = document.getElementById("confirm-ok-btn");
  let confirmDialogToken = 0;

  function openConfirmDialog({ title, message, note, confirmText, onConfirm }) {
    if (confirmDialog.hasAttribute("data-closing")) {
      confirmDialog.removeAttribute("data-closing");
      if (confirmDialog.open) confirmDialog.close();
    }
    const token = ++confirmDialogToken;
    setButtonLoading(confirmOkBtn, false);
    document.getElementById("confirm-dialog-title").textContent = title || "确认操作";
    document.getElementById("confirm-dialog-message").textContent = message || "";
    document.getElementById("confirm-dialog-note").textContent = note || "";
    confirmOkBtn.textContent = confirmText || "确认";
    confirmOkBtn.disabled = false;
    state.pendingConfirm = { token, fn: onConfirm, busy: false };
    confirmDialog.showModal();
    // Safe focus explicitly lands on Cancel to avoid accidental Enter confirmation
    requestAnimationFrame(() => confirmCancelBtn.focus());
  }

  confirmDialog.addEventListener("close", () => {
    confirmDialogToken += 1;
    state.pendingConfirm = null;
    setButtonLoading(confirmOkBtn, false);
  });

  confirmCancelBtn.addEventListener("click", () => {
    state.pendingConfirm = null;
    closeDialogSmooth(confirmDialog);
  });

  confirmOkBtn.addEventListener("click", async () => {
    const pending = state.pendingConfirm;
    if (!pending || typeof pending.fn !== "function") {
      closeDialogSmooth(confirmDialog);
      return;
    }
    if (pending.busy) return;
    pending.busy = true;
    const { token, fn } = pending;
    setButtonLoading(confirmOkBtn, true, "处理中…");
    try {
      await fn();
      if (state.pendingConfirm === pending && confirmDialogToken === token) {
        state.pendingConfirm = null;
        closeDialogSmooth(confirmDialog);
      }
    } catch (err) {
      if (err.status !== 401) notify(err.message || "操作失败");
    } finally {
      pending.busy = false;
      if (confirmDialogToken === token) {
        setButtonLoading(confirmOkBtn, false);
      }
    }
  });

  // ================================================================
  // Dialog 5: One-Time Generated Password Notice
  // ================================================================
  const secretDialog = document.getElementById("secret-dialog");
  function openSecretDialog(username, password, kindLabel = "用户") {
    document.getElementById("secret-dialog-desc").textContent = `${kindLabel} ${username} 已创建，系统为其生成了初始登录密码：`;
    document.getElementById("secret-dialog-value").textContent = password;
    secretDialog.showModal();
  }

  document.getElementById("secret-copy-btn").addEventListener("click", async () => {
    const val = document.getElementById("secret-dialog-value").textContent || "";
    try {
      await navigator.clipboard.writeText(val);
      notify("已复制初始密码到剪贴板");
    } catch (_) {
      notify("请手动选中密码复制");
    }
  });

  // ================================================================
  // Dialog Close Buttons + Smooth Exit + Safari closedby="any" Fallback
  // ================================================================
  document.querySelectorAll("[data-close-dialog]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const dlg = document.getElementById(btn.dataset.closeDialog);
      if (dlg?.open) closeDialogSmooth(dlg);
    });
  });

  document.querySelectorAll("dialog").forEach((dlg) => {
    dlg.addEventListener("cancel", (e) => {
      if (!supportsTopLayerExit() && !prefersReducedMotion()) {
        e.preventDefault();
        closeDialogSmooth(dlg);
      }
    });
    dlg.addEventListener("close", () => {
      const idx = openDialogStack.indexOf(dlg);
      if (idx >= 0) openDialogStack.splice(idx, 1);
      if (toastEl && dlg.contains(toastEl)) {
        restoreToastHost(toastActive, toastActive);
      }
    });
  });

  if (!("closedBy" in HTMLDialogElement.prototype)) {
    const isOutside = (e, d) => {
      const r = d.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    for (const d of document.querySelectorAll('dialog[closedby="any"]')) {
      let downOut = false;
      d.addEventListener("pointerdown", (e) => { downOut = isOutside(e, d); });
      d.addEventListener("pointerup", (e) => { if (downOut && isOutside(e, d)) closeDialogSmooth(d); });
    }
  }

  // ================================================================
  // Hash Routing (Preview / QA) & Initial Session Bootstrap
  // ================================================================
  async function applyHashIfPreview() {
    const rawHash = window.location.hash.replace(/^#/, "");
    if (!rawHash) return false;
    const params = new URLSearchParams(rawHash);
    if (!FORCE_DEMO && !STANDALONE_DEMO_FALLBACK && !state.currentUser) return false;

    const screen = params.get("screen");
    if (screen === "console") {
      if (!state.currentUser) {
        state.mode = "demo";
        await loadBootstrap(true);
      }
      showScreen("console");
      const tab = params.get("tab");
      if (tab && TAB_TITLES[tab]) switchTab(tab);
      const openMenu = params.get("openMenu");
      if (openMenu) {
        const menu = document.getElementById(openMenu);
        const trig = document.querySelector(`[data-menu-trigger="${cssEscape(openMenu)}"]`);
        if (menu) {
          intendedOpenMenuId = openMenu;
          intendedOpenMenuTab = state.activeTab;
          fillLazyMenu(menu);
          menu.classList.add("open");
          trig?.setAttribute("aria-expanded", "true");
          positionMenuCard(menu, trig);
        }
      }
      const modal = params.get("modal");
      if (modal === "add") openAccountDialog(null);
      if (modal === "admin") openAdminDialog(null);
      if (modal === "node") openNodeDialog(null);
      if (modal === "subscription") openSubscriptionDialog(null);
      if (modal === "drawer") openDrawer();
      return true;
    }
    return false;
  }

  async function init() {
    purgeLegacyBrowserTokens();
    try {
      if (await applyHashIfPreview()) return;

      if (FORCE_DEMO) {
        await loadBootstrap(true);
        return;
      }

      if (STANDALONE_DEMO_FALLBACK) {
        return;
      }

      // Restore session via silent 200 probe (zero console 401 noise when logged out).
      try {
        const authed = await loadBootstrap(true, { probe: true, silentAuth: true, silentProgress: true });
        if (authed === true) {
          switchTab(state.activeTab);
          showScreen("console");
        } else if (authed === false) {
          showScreen("login");
        }
      } catch (err) {
        if (err && (err.status === 401 || err.status === 403)) {
          clearSessionAndReturnToLogin("", { broadcast: false });
        } else {
          showScreen("login");
          document.getElementById("login-error").textContent =
            err?.message ? `${err.message}，请稍后刷新页面重试` : "暂时无法连接控制面，请刷新重试";
        }
      }
    } finally {
      delete document.documentElement.dataset.booting;
    }
  }

  window.addEventListener("storage", (e) => {
    if (e.key === SIGNOUT_BROADCAST_KEY && e.newValue && state.mode === "live") {
      resetSessionUI({ broadcast: false });
    }
  });

  window.addEventListener("hashchange", () => {
    applyHashIfPreview();
  });

  init();
})();
