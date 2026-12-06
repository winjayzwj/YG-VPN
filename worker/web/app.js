(() => {
  "use strict";

  const LEGACY_TOKEN_KEYS = ["yg_vpn_admin_token", "yg_admin_access_token"];
  const SIGNOUT_BROADCAST_KEY = "yg_vpn_admin_signout_ts";
  const TAB_KEY = "yg_vpn_admin_tab";
  const URL_PARAMS = new URLSearchParams(window.location.search);
  const FORCE_DEMO = URL_PARAMS.get("demo") === "1";
  const STANDALONE_DEMO_FALLBACK = Boolean(window.__YG_STANDALONE_DEMO__);
  const API_BASE = (URL_PARAMS.get("api") || "").replace(/\/$/, "");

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
    accounts: "用户",
    nodes: "节点",
    devices: "设备",
    admins: "管理员",
    audit: "审计日志"
  };

  const NODE_STATUS_LABELS = {
    online: "在线",
    maintenance: "维护中",
    offline: "已停用"
  };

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

  // ================================================================
  // Latency Badge (<=1000 green, 1001-2000 orange, >2000 black, timeout red)
  // ================================================================
  function getLatencyBadge(node) {
    if (node.status === "maintenance") {
      return { text: "维护中", cls: "orange", colorVar: "var(--lg-warn)" };
    }
    if (node.status === "offline") {
      return { text: "已停用", cls: "muted", colorVar: "var(--lg-muted)" };
    }
    if (node.latencyMs === null || node.latencyMs === undefined || node.latencyMs < 0) {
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
          assignedCount: 4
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
          assignedCount: 2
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
          assignedCount: 2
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
          assignedCount: 1
        }
      ],
      accounts: [
        {
          id: "00000000-0000-4000-8000-000000000002",
          username: "alice",
          email: "alice@ygvpn.example",
          role: "家人",
          isAdmin: false,
          accountType: "user",
          status: "active",
          maxDevices: 3,
          expiresAt: null,
          syncVersion: 9,
          nodeIds: ["jp-tyo-3", "sg-sin-1"],
          defaultNodeId: "jp-tyo-3",
          devices: [
            { id: "10000000-0000-4000-8000-000000000003", deviceName: "Alice MacBook Air", osVersion: "macOS 15.4", tunnelIP: "10.66.66.4", lastSeenAt: ago(14), isCurrent: false }
          ]
        },
        {
          id: "00000000-0000-4000-8000-000000000003",
          username: "studio-dev",
          email: "dev@ygvpn.example",
          role: "研发机",
          isAdmin: false,
          accountType: "user",
          status: "active",
          maxDevices: 2,
          expiresAt: null,
          syncVersion: 6,
          nodeIds: ["jp-tyo-3", "us-lax-1"],
          defaultNodeId: "jp-tyo-3",
          devices: [
            { id: "10000000-0000-4000-8000-000000000004", deviceName: "Build Mini M4", osVersion: "macOS 15.5", tunnelIP: "10.66.66.5", lastSeenAt: ago(960), isCurrent: false }
          ]
        },
        {
          id: "00000000-0000-4000-8000-000000000004",
          username: "guest-tmp",
          email: "guest@ygvpn.example",
          role: "访客",
          isAdmin: false,
          accountType: "user",
          status: "active",
          maxDevices: 1,
          expiresAt: null,
          syncVersion: 3,
          nodeIds: ["jp-tyo-3"],
          defaultNodeId: "jp-tyo-3",
          devices: [
            { id: "10000000-0000-4000-8000-000000000005", deviceName: "Guest Air", osVersion: "macOS 15.2", tunnelIP: "10.66.66.6", lastSeenAt: ago(4320), isCurrent: false }
          ]
        }
      ],
      auditLogs: [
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
    accounts: [],
    auditLogs: [],
    adminSessions: [],
    cacheStats: null,
    activeTab: TAB_TITLES[readSavedTab()] ? readSavedTab() : "accounts",
    filterNodeId: null,
    searchQuery: "",
    deviceSearchQuery: "",
    adminSearchQuery: "",
    auditFilter: "all",
    lastSyncedAt: null,
    busyKeys: new Set(),
    pendingConfirm: null
  };

  let demoStore = createDemoState();
  let toastTimer = null;

  // ================================================================
  // Toast & Screen Reader Announcements
  // ================================================================
  const toastEl = document.getElementById("lg-toast");
  const toastText = document.getElementById("lg-toast-text");
  const srLive = document.getElementById("sr-live");

  function notify(msg) {
    if (!msg) return;
    if (document.querySelector("dialog[open]")) {
      srLive.textContent = msg;
      return;
    }
    toastText.textContent = msg;
    if (typeof toastEl.showPopover === "function") {
      try { toastEl.showPopover(); } catch (_) {}
    }
    if (typeof document.ariaNotify === "function") {
      document.ariaNotify(msg);
    } else {
      srLive.textContent = "";
      requestAnimationFrame(() => { srLive.textContent = msg; });
    }
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      if (!toastEl.matches(":focus-within") && typeof toastEl.hidePopover === "function") {
        try { toastEl.hidePopover(); } catch (_) {}
      }
    }, 3000);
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

  function clearSessionAndReturnToLogin(reason) {
    state.currentUser = null;
    purgeLegacyBrowserTokens();
    delete document.documentElement.dataset.booting;
    showScreen("login");
    if (reason) {
      document.getElementById("login-error").textContent = reason;
    }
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
      node.assignedCount = demoStore.accounts.filter((a) => a.nodeIds.includes(node.id)).length;
    }
  }

  async function loadBootstrap(silent = false, extraOptions = {}) {
    if (state.mode === "demo") {
      syncDemoAssignedCounts();
      state.currentUser = demoStore.currentUser;
      state.admins = demoStore.admins;
      state.nodes = demoStore.nodes;
      state.accounts = demoStore.accounts;
      state.auditLogs = demoStore.auditLogs;
      state.lastSyncedAt = new Date();
      renderAll();
      if (!silent) notify("已刷新本地演示数据");
      return;
    }

    const bootstrapPath = extraOptions.probe
      ? "/api/v1/admin/bootstrap?probe=1"
      : extraOptions.forceRefresh
        ? "/api/v1/admin/bootstrap?refresh=1"
        : "/api/v1/admin/bootstrap";
    const data = await apiRequest(bootstrapPath, extraOptions);
    if (extraOptions.probe && data.authenticated === false) {
      return false;
    }
    state.currentUser = data.currentUser;
    state.admins = Array.isArray(data.admins) ? data.admins : [];
    state.nodes = Array.isArray(data.nodes) ? data.nodes : [];
    state.accounts = Array.isArray(data.accounts) ? data.accounts : [];
    state.lastSyncedAt = new Date();
    renderAll();
    if (!silent) notify("已同步最新节点与账号状态");
    return true;
  }

  async function loadAuditLogs(silent = true) {
    if (state.mode === "demo") {
      state.auditLogs = demoStore.auditLogs;
      renderAudit();
      if (!silent) notify("已刷新审计日志");
      return;
    }

    const refreshBtn = document.getElementById("btn-refresh-audit");
    const listEl = document.getElementById("audit-list");
    if (!state.auditLogs.length && listEl) {
      listEl.innerHTML = skeletonHTML(3);
    }
    if (!silent) setButtonLoading(refreshBtn, true, "刷新中…");
    try {
      const data = await apiRequest("/api/v1/admin/audit?limit=50");
      state.auditLogs = Array.isArray(data.logs) ? data.logs : [];
      renderAudit();
      if (!silent) notify("已刷新审计日志");
    } catch (err) {
      if (err.status !== 401) {
        notify(err.message || "加载审计日志失败");
      }
    } finally {
      if (!silent) setButtonLoading(refreshBtn, false);
    }
  }

  // ================================================================
  // Glisse Menu Manager (Smart Viewport Clamping + Light Dismiss)
  // ================================================================
  function closeAllMenus() {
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
  const PLUS_ICON_SVG = '<svg class="lg-btn-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><path d="M8 3v10M3 8h10" /></svg>';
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

    document.addEventListener("pointermove", (e) => {
      const target = e.target.closest?.('.lg-button, .lg-glass[data-glint="true"]');
      if (!target) return;
      const rect = target.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      target.style.setProperty("--lg-x", `${Math.round(e.clientX - rect.left)}px`);
      target.style.setProperty("--lg-y", `${Math.round(e.clientY - rect.top)}px`);
    }, { passive: true });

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
    window.addEventListener("resize", () => requestAnimationFrame(syncSidebarActivePill), { passive: true });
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
      renderAll();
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
    document.querySelectorAll(".sub-tab").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `tab-${tabName}`);
    });
    document.getElementById("mobile-page-title").textContent = TAB_TITLES[tabName];
    requestAnimationFrame(syncSidebarActivePill);
    if (tabName === "audit") {
      loadAuditLogs(true);
    } else if (tabName === "admins") {
      loadAdminOps(true);
    }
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
      await loadBootstrap(false, { forceRefresh: true });
      if (state.activeTab === "audit") {
        await loadAuditLogs(true);
      } else if (state.activeTab === "admins") {
        await loadAdminOps(true);
      }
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
      state.currentUser = null;
      purgeLegacyBrowserTokens();
      broadcastSignout();
      if (!FORCE_DEMO && !STANDALONE_DEMO_FALLBACK) {
        pwInput.value = "";
      }
      showScreen("login");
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

    const modePill = document.getElementById("sidebar-mode-pill");
    if (state.mode === "demo") {
      modePill.textContent = "演示数据";
      modePill.classList.add("demo");
    } else {
      modePill.textContent = "控制面";
      modePill.classList.remove("demo");
    }

    const totalDevices = state.accounts.reduce((sum, acc) => sum + (acc.devices?.length || 0), 0);
    document.getElementById("nav-count-accounts").textContent = String(state.accounts.length);
    document.getElementById("nav-count-nodes").textContent = String(state.nodes.length);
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
        <span class="mono" style="font-size:11.5px;color:var(--lg-subtle);">${state.accounts.length}</span>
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
            <span class="mono" style="font-size:11.5px;color:var(--lg-subtle);">${count}</span>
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
        container.innerHTML = `
          <div class="empty-state empty-state-cta">
            <div>暂无用户</div>
            <button type="button" class="lg-button lg-button-add" data-size="md" data-icon="true" id="btn-empty-add-account">${PLUS_ICON_SVG}<span>新增用户</span></button>
          </div>
        `;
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

        const assignMenuId = `assign-menu-${acc.id}`;
        const moreMenuId = `more-menu-${acc.id}`;
        const isDisabled = acc.status === "disabled";
        const devs = acc.devices || [];

        return `
          <div class="account-row ${isDisabled ? "disabled-row" : ""}">
            <div class="user-cell">
              <span class="user-avatar">${escapeHtml((acc.username || "?").slice(0, 1).toUpperCase())}</span>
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
              ${chipsHTML || '<span style="font-size:12px;color:var(--lg-subtle);">暂未分配节点</span>'}
              <div class="lg-menu-anchor">
                <button type="button" class="assign-trigger" data-menu-trigger="${escapeHtml(assignMenuId)}" aria-haspopup="menu" aria-expanded="false">
                  <span>分配</span>
                  <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"><polyline points="6 9 12 15 18 9"/></svg>
                </button>
                <div class="lg-menu-card" id="${escapeHtml(assignMenuId)}" data-align="start" role="menu" aria-label="为 ${escapeHtml(acc.username)} 分配节点">
                  <div class="lg-menu-label">为 ${escapeHtml(acc.username)} 指定可用节点</div>
                  ${state.nodes.map((n) => {
                    const checked = nids.includes(n.id);
                    const badge = getLatencyBadge(n);
                    const busy = state.busyKeys.has(`toggle:${acc.id}:${n.id}`);
                    return `
                      <button type="button" class="lg-menu-item" role="menuitemcheckbox" aria-checked="${checked}" data-toggle-node="${escapeHtml(acc.id)}|${escapeHtml(n.id)}" ${busy ? "disabled" : ""}>
                        <span class="lg-menu-item-left">
                          <span class="lg-menu-check">${busy ? '<span class="lg-spinner lg-spinner-sm" aria-hidden="true"></span>' : (checked ? "✓" : "")}</span>
                          ${flagIcon(n.regionCode)}
                          <span>${escapeHtml(n.name)}</span>
                        </span>
                        <span class="mono" style="font-size:11px;color:${badge.colorVar};">${escapeHtml(badge.text)}</span>
                      </button>
                    `;
                  }).join("")}
                </div>
              </div>
            </div>

            <div class="device-cell mono">${devs.length} / ${acc.maxDevices} 台</div>

            <div class="row-actions-cell">
              <div class="lg-menu-anchor">
                <button type="button" class="lg-button" data-size="icon" data-variant="ghost" data-menu-trigger="${escapeHtml(moreMenuId)}" aria-haspopup="menu" aria-expanded="false" aria-label="${escapeHtml(acc.username)} 更多操作">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor"><circle cx="5" cy="12" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="19" cy="12" r="1.8"/></svg>
                </button>
                <div class="lg-menu-card" id="${escapeHtml(moreMenuId)}" role="menu" aria-label="${escapeHtml(acc.username)} 操作菜单">
                  <button type="button" class="lg-menu-item" role="menuitem" data-open-detail="${escapeHtml(acc.id)}">
                    <span class="lg-menu-item-left">查看已绑定设备</span>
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
    document.getElementById("summary-text").textContent =
      `${state.accounts.length} 位用户 · ${onlineCount}/${state.nodes.length} 节点在线 · ${totalDevs} 台设备`;
    document.getElementById("footer-sync-meta").textContent = state.mode === "demo"
      ? "演示数据"
      : state.lastSyncedAt
        ? `同步于 ${formatLocalDateTime(state.lastSyncedAt.toISOString()).slice(11)}`
        : "";

    bindAccountRowEvents(container);
  }

  function bindAccountRowEvents(container) {
    const emptyAddBtn = container.querySelector("#btn-empty-add-account");
    if (emptyAddBtn) {
      emptyAddBtn.addEventListener("click", () => openAccountDialog(null));
    }

    container.querySelectorAll("[data-toggle-node]").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        e.stopPropagation();
        const [accId, nodeId] = btn.dataset.toggleNode.split("|");
        await handleToggleAccountNode(accId, nodeId);
      });
    });

    container.querySelectorAll("[data-open-detail]").forEach((btn) => {
      btn.addEventListener("click", () => {
        closeAllMenus();
        openDetailDialog(btn.dataset.openDetail);
      });
    });

    container.querySelectorAll("[data-edit-acc]").forEach((btn) => {
      btn.addEventListener("click", () => {
        closeAllMenus();
        const acc = state.accounts.find((a) => a.id === btn.dataset.editAcc);
        if (acc) openAccountDialog(acc);
      });
    });

    container.querySelectorAll("[data-delete-acc]").forEach((btn) => {
      btn.addEventListener("click", () => {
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
      });
    });
  }

  async function handleToggleAccountNode(accId, nodeId) {
    const acc = state.accounts.find((a) => a.id === accId);
    const node = state.nodes.find((n) => n.id === nodeId);
    if (!acc || !node) return;
    const key = `toggle:${accId}:${nodeId}`;
    if (state.busyKeys.has(key)) return;

    const currentlyAssigned = (acc.nodeIds || []).includes(nodeId);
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
        acc.nodeIds = Array.isArray(res.nodeIds) ? res.nodeIds : [];
        acc.defaultNodeId = res.defaultNodeId ?? null;
        acc.syncVersion = res.syncVersion ?? acc.syncVersion;
      }

      state.busyKeys.delete(key);
      renderAll();

      // Keep the assign menu open for smooth multi-node toggling
      const menu = document.getElementById(`assign-menu-${acc.id}`);
      const trig = document.querySelector(`[data-menu-trigger="assign-menu-${acc.id}"]`);
      if (menu && trig) {
        menu.classList.add("open");
        trig.setAttribute("aria-expanded", "true");
        positionMenuCard(menu, trig);
      }

      notify(
        currentlyAssigned
          ? `已收回 ${acc.username} 的「${node.name}」权限（v${acc.syncVersion}）`
          : `已为 ${acc.username} 分配「${node.name}」（v${acc.syncVersion}）`
      );
    } catch (err) {
      state.busyKeys.delete(key);
      renderAccounts();
      if (err.status !== 401) notify(err.message || "更新节点授权失败");
    }
  }

  function renderNodesGrid() {
    const grid = document.getElementById("nodes-grid");
    if (!state.nodes.length) {
      grid.innerHTML = `
        <div class="lg-glass list-card empty-state empty-state-cta" style="grid-column:1 / -1;">
          <div>暂无节点</div>
          <div style="display:flex;gap:10px;flex-wrap:wrap;">
            <button type="button" class="lg-button lg-button-add" data-size="md" data-icon="true" id="btn-empty-add-node">${PLUS_ICON_SVG}<span>新增服务器</span></button>
            <button type="button" class="lg-button" data-size="md" id="btn-empty-deploy-node">生成部署脚本</button>
          </div>
        </div>
      `;
      grid.querySelector("#btn-empty-add-node")?.addEventListener("click", () => openNodeDialog(null));
      grid.querySelector("#btn-empty-deploy-node")?.addEventListener("click", () => openDeployDialog(null));
      return;
    }

    grid.innerHTML = state.nodes.map((n) => {
      const users = state.accounts.filter((a) => (a.nodeIds || []).includes(n.id));
      const badge = getLatencyBadge(n);
      const switchBusy = state.busyKeys.has(`node-status:${n.id}`);
      const statusBtn = (st, label) => {
        const loading = state.busyKeys.has(`node-status:${n.id}:${st}`);
        const content = loading
          ? `<span class="lg-spinner lg-spinner-sm" aria-hidden="true"></span><span>${label}</span>`
          : label;
        return `<button type="button" data-node-status="${st}" data-node-id="${escapeHtml(n.id)}" aria-pressed="${n.status === st}"${loading ? ' data-loading="true"' : ""}${switchBusy ? " disabled" : ""}>${content}</button>`;
      };
      const protos = Array.isArray(n.protocols) && n.protocols.length
        ? n.protocols
        : [n.hasWireGuard ? "WG" : null, n.hasExtraProxies ? "Proxy" : null].filter(Boolean);
      const endpointLabel = n.endpointHost
        ? `${n.endpointHost}${n.endpointPort ? `:${n.endpointPort}` : ""}`
        : (n.exitIP || "未配置地址");

      return `
        <article class="lg-glass node-card" data-glint="true">
          <div class="node-card-top">
            <div class="node-card-id">
              ${flagIcon(n.regionCode)}
              <div class="node-card-titles">
                <div class="node-card-name">
                  <span>${escapeHtml(n.name)}</span>
                  ${n.serverLabel ? `<span class="node-card-region">· ${escapeHtml(n.serverLabel)}</span>` : ""}
                </div>
                <div class="node-card-sub mono" title="${escapeHtml(endpointLabel)}">${escapeHtml(n.exitIP || endpointLabel)} · ${escapeHtml(n.id)}</div>
              </div>
            </div>
            <div class="node-card-controls">
              <span class="ms-badge ${badge.cls} mono">${escapeHtml(badge.text)}</span>
            </div>
          </div>

          <div class="node-status-bar">
            <div class="proto-list">
              ${protos.map((p) => `<span class="proto-chip mono">${escapeHtml(p)}</span>`).join("")}
              ${n.relay ? '<span class="proto-chip mono">SSH Relay</span>' : ""}
            </div>
            <div class="lg-segmented node-status-seg" role="group" aria-label="切换 ${escapeHtml(n.name)} 运行状态">
              ${statusBtn("online", "在线")}
              ${statusBtn("maintenance", "维护中")}
              ${statusBtn("offline", "已停用")}
            </div>
          </div>

          <div class="node-card-foot">
            <span class="node-card-users" title="${escapeHtml(users.map((u) => u.username).join("、") || "无")}">
              已分配（${users.length}）：${escapeHtml(users.map((u) => u.username).join("、") || "无")}
            </span>
            <div class="node-card-actions">
              <button type="button" class="lg-button" data-size="sm" data-variant="ghost" data-edit-node="${escapeHtml(n.id)}">配置</button>
              <button type="button" class="lg-button" data-size="sm" data-variant="ghost" data-deploy-node="${escapeHtml(n.id)}">部署</button>
              <button type="button" class="lg-button" data-size="sm" data-variant="ghost" style="color:var(--lg-destructive);" data-delete-node="${escapeHtml(n.id)}">删除</button>
            </div>
          </div>
        </article>
      `;
    }).join("");

    grid.querySelectorAll("[data-node-status]").forEach((btn) => {
      btn.addEventListener("click", () => {
        setNodeStatus(btn.dataset.nodeId, btn.dataset.nodeStatus);
      });
    });

    grid.querySelectorAll("[data-edit-node]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const node = state.nodes.find((n) => n.id === btn.dataset.editNode);
        if (node) openNodeDialog(node);
      });
    });

    grid.querySelectorAll("[data-deploy-node]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const node = state.nodes.find((n) => n.id === btn.dataset.deployNode);
        openDeployDialog(node || null);
      });
    });

    grid.querySelectorAll("[data-delete-node]").forEach((btn) => {
      btn.addEventListener("click", () => {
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
    renderNodesGrid();

    try {
      let affectedCount = 0;
      if (state.mode === "demo") {
        node.status = nextStatus;
        if (nextStatus === "online" && node.latencyMs === null) {
          node.latencyMs = 165;
        }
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
          if (idx >= 0) state.nodes[idx] = res.node;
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
      renderNodesGrid();
      if (err.status !== 401) notify(err.message || "更新节点状态失败");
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
      container.innerHTML = rows.map((d) => `
        <div class="device-row">
          <div style="min-width:0;">
            <div class="device-title">${escapeHtml(d.deviceName || "macOS Device")}</div>
            <div class="device-sub">${escapeHtml(d.osVersion || "macOS")}</div>
          </div>
          <div class="user-cell">
            <span class="user-avatar" style="width:26px;height:26px;border-radius:8px;font-size:11px;">${escapeHtml((d.username || "?").slice(0, 1).toUpperCase())}</span>
            <div class="user-text">
              <div style="font-size:13px;font-weight:550;">${escapeHtml(d.username)}</div>
              <div class="user-email">${escapeHtml(d.role || "")}</div>
            </div>
          </div>
          <div><span class="device-ip-pill mono">${escapeHtml(d.tunnelIP || "待分配")}/32</span></div>
          <div class="device-seen" title="${escapeHtml(formatLocalDateTime(d.lastSeenAt))}">${escapeHtml(formatRelativeTime(d.lastSeenAt))}</div>
          <div style="display:flex;justify-content:flex-end;">
            <button type="button" class="lg-button" data-size="sm" data-destructive="true" data-revoke-device="${escapeHtml(d.accountId)}|${escapeHtml(d.id)}">撤销</button>
          </div>
        </div>
      `).join("");
    }

    document.getElementById("devices-summary-text").textContent =
      `共 ${flattened.length} 台设备 · ${state.accounts.filter((a) => (a.devices?.length || 0) > 0).length} 位用户`;

    container.querySelectorAll("[data-revoke-device]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const [accId, devId] = btn.dataset.revokeDevice.split("|");
        promptRevokeDevice(accId, devId, false);
      });
    });
  }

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
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor"><circle cx="5" cy="12" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="19" cy="12" r="1.8"/></svg>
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
    "admin.device_revoked": { label: "管理员撤销设备", dot: "danger", group: "device" },
    "client.device_revoked": { label: "用户自行移除设备", dot: "warn", group: "device" },
    "admin.node_created": { label: "新增节点", dot: "ok", group: "node" },
    "admin.node_updated": { label: "修改节点配置/状态", dot: "", group: "node" },
    "admin.node_deleted": { label: "删除节点", dot: "danger", group: "node" },
    "admin.node_enroll_created": { label: "签发节点注册令牌", dot: "ok", group: "node" },
    "admin.node_enrolled": { label: "节点自动注册入库", dot: "ok", group: "node" },
    "admin.session_revoked": { label: "踢出管理员会话", dot: "warn", group: "admin" },
    "admin.cache_cleared": { label: "清理热数据缓存", dot: "", group: "admin" }
  };

  function formatAuditDetail(entry) {
    const detail = entry.detail && typeof entry.detail === "object" ? entry.detail : {};
    const parts = [];
    if (detail.username) parts.push(`账号 ${detail.username}`);
    if (detail.role) parts.push(`角色 ${detail.role}`);
    if (detail.name) parts.push(`节点 ${detail.name}`);
    if (detail.nodeId) parts.push(`节点 ${detail.nodeId}`);
    if (detail.status) parts.push(`状态 → ${detail.status}`);
    if (typeof detail.affectedUsers === "number" && detail.affectedUsers > 0) {
      parts.push(`触发 ${detail.affectedUsers} 位用户同步`);
    }
    if (detail.deviceName) parts.push(`设备 ${detail.deviceName}`);
    if (detail.tunnelIP) parts.push(`IP ${detail.tunnelIP}/32`);
    if (Array.isArray(detail.changedFields) && detail.changedFields.length) {
      parts.push(`变更：${detail.changedFields.join(", ")}`);
    }
    if (Array.isArray(detail.nodeIds)) {
      parts.push(`初始节点 ${detail.nodeIds.length} 个`);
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

  function renderAll() {
    renderSidebarMeta();
    renderFilterMenu();
    renderAccounts();
    renderNodesGrid();
    renderDevices();
    renderAdmins();
    renderAdminSessions();
    renderCacheStats();
    renderAudit();
    applySiblingIndices(document.getElementById("accounts-list"));
    applySiblingIndices(document.getElementById("nodes-grid"));
    applySiblingIndices(document.getElementById("devices-list"));
    applySiblingIndices(document.getElementById("admins-list"));
    applySiblingIndices(document.getElementById("audit-list"));
    requestAnimationFrame(syncSidebarActivePill);
  }

  // ================================================================
  // Search & Audit Filter Bindings
  // ================================================================
  document.getElementById("search-input").addEventListener("input", (e) => {
    state.searchQuery = e.target.value;
    renderAccounts();
  });

  document.getElementById("device-search-input").addEventListener("input", (e) => {
    state.deviceSearchQuery = e.target.value;
    renderDevices();
  });

  document.getElementById("admin-search-input").addEventListener("input", (e) => {
    state.adminSearchQuery = e.target.value;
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
  // Dialog 1: Create / Edit Account
  // ================================================================
  const accountDialog = document.getElementById("account-dialog");
  const accountForm = document.getElementById("account-form");
  const accountFormError = document.getElementById("account-form-error");

  function openAccountDialog(existingAcc) {
    const isEdit = Boolean(existingAcc);
    accountForm.reset();
    accountFormError.textContent = "";

    document.getElementById("account-dialog-title").textContent = isEdit ? `编辑用户 · ${existingAcc.username}` : "新增用户";
    document.getElementById("account-submit-btn").textContent = isEdit ? "保存" : "创建";
    document.getElementById("acc-id").value = isEdit ? existingAcc.id : "";
    document.getElementById("acc-username").value = isEdit ? existingAcc.username : "";
    document.getElementById("acc-role").value = isEdit ? (existingAcc.role || "") : "成员";
    document.getElementById("acc-email").value = isEdit ? existingAcc.email : "";
    document.getElementById("acc-quota").value = isEdit ? String(existingAcc.maxDevices || 3) : "3";

    const statusField = document.getElementById("acc-status-field");
    statusField.hidden = !isEdit;
    document.getElementById("acc-status").value = isEdit ? (existingAcc.status || "active") : "active";

    const pwLabel = document.getElementById("acc-password-label");
    const pwField = document.getElementById("acc-password");
    pwLabel.textContent = isEdit ? "重置密码" : "初始密码";
    pwField.placeholder = isEdit ? "留空保持不变" : "留空自动生成";

    const selectedNodes = isEdit
      ? new Set(existingAcc.nodeIds || [])
      : new Set(state.nodes.length ? [state.nodes[0].id] : []);

    document.getElementById("acc-node-picks").innerHTML = state.nodes.map((n) => {
      const statusTag = n.status === "maintenance"
        ? '<span style="margin-left:auto;font-size:10.5px;color:var(--lg-warn);font-weight:600;flex-shrink:0;">维护</span>'
        : n.status === "offline"
          ? '<span style="margin-left:auto;font-size:10.5px;color:var(--lg-muted);font-weight:600;flex-shrink:0;">已停用</span>'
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

    accountDialog.showModal();
  }

  document.getElementById("btn-add-account").addEventListener("click", () => openAccountDialog(null));

  accountForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    accountFormError.textContent = "";
    const fd = new FormData(accountForm);
    const editingId = String(fd.get("accountId") || "").trim();
    const username = String(fd.get("username") || "").trim();
    const email = String(fd.get("email") || "").trim();
    const role = String(fd.get("role") || "").trim();
    const password = String(fd.get("password") || "");
    const maxDevices = Math.max(1, Math.min(50, Number(fd.get("maxDevices") || 3)));
    const status = String(fd.get("status") || "active");
    const nodeIds = fd.getAll("nodeIds").map(String);

    if (!username || !email) {
      accountFormError.textContent = "请填写用户名与有效邮箱。";
      return;
    }
    if (password && password.length < 6) {
      accountFormError.textContent = "密码长度至少需要 6 位。";
      return;
    }

    const submitBtn = document.getElementById("account-submit-btn");
    setButtonLoading(submitBtn, true, editingId ? "保存中…" : "创建中…");

    try {
      if (editingId) {
        const payload = { username, email, role, status, maxDevices, nodeIds };
        if (password) payload.password = password;

        if (state.mode === "demo") {
          const acc = state.accounts.find((a) => a.id === editingId);
          if (acc) {
            acc.username = username;
            acc.email = email;
            acc.role = role || "成员";
            acc.status = status;
            acc.maxDevices = maxDevices;
            acc.nodeIds = nodeIds;
            acc.syncVersion = (acc.syncVersion || 1) + 1;
            if (status === "disabled") acc.devices = [];
            syncDemoAssignedCounts();
            pushDemoAudit("admin.account_updated", "user", username, { username, status, changedFields: password ? ["profile", "password"] : ["profile"] });
          }
        } else {
          const res = await apiRequest(`/api/v1/admin/accounts/${encodeURIComponent(editingId)}`, {
            method: "PATCH",
            body: payload
          });
          if (res?.account) {
            const idx = state.accounts.findIndex((a) => a.id === editingId);
            if (idx >= 0) state.accounts[idx] = res.account;
          }
        }
        accountDialog.close();
        renderAll();
        notify(`已更新用户 ${username}`);
      } else {
        let generatedPassword = "";
        if (state.mode === "demo") {
          generatedPassword = password ? "" : `yg-${Math.random().toString(36).slice(2, 10)}A9`;
          const newAcc = {
            id: `00000000-0000-4000-8000-${String(Date.now()).slice(-12)}`,
            username,
            email,
            role: role || "成员",
            isAdmin: false,
            accountType: "user",
            status: "active",
            maxDevices,
            expiresAt: null,
            syncVersion: 1,
            nodeIds,
            defaultNodeId: nodeIds[0] || null,
            devices: []
          };
          demoStore.accounts.push(newAcc);
          syncDemoAssignedCounts();
          pushDemoAudit("admin.account_created", "user", username, { username, maxDevices, nodeIds });
        } else {
          const res = await apiRequest("/api/v1/admin/accounts", {
            method: "POST",
            body: { username, email, password, role, maxDevices, nodeIds }
          });
          if (res?.account) state.accounts.push(res.account);
          generatedPassword = res?.generatedPassword || "";
        }

        accountDialog.close();
        renderAll();
        if (generatedPassword) {
          openSecretDialog(username, generatedPassword, "用户");
        } else {
          notify(`已创建用户 ${username}`);
        }
      }
    } catch (err) {
      accountFormError.textContent = err.message || "保存用户失败";
    } finally {
      setButtonLoading(submitBtn, false);
    }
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

  function openAdminDialog(existingAdmin) {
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

    const submitBtn = document.getElementById("admin-submit-btn");
    setButtonLoading(submitBtn, true, editingId ? "保存中…" : "创建中…");

    try {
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
        adminDialog.close();
        renderAll();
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

        adminDialog.close();
        renderAll();
        if (generatedPassword) {
          openSecretDialog(username, generatedPassword, "管理员");
        } else {
          notify(`已创建管理员 ${username}`);
        }
      }
    } catch (err) {
      adminFormError.textContent = err.message || "保存管理员失败";
    } finally {
      setButtonLoading(submitBtn, false);
    }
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
    const devs = acc.devices || [];

    document.getElementById("detail-dialog-title").textContent = `${acc.username} · 设备与同步预览`;
    document.getElementById("detail-dialog-body").innerHTML = `
      <div style="font-size:12.5px;color:var(--lg-muted);margin-bottom:10px;">
        该账号在 macOS 客户端登录后将同步以下 <strong>${assigned.length}</strong> 个节点（版本 <span class="mono">v${acc.syncVersion || 1}</span>）：
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:16px;">
        ${assigned.map((n) => {
          const cls = n.status === "maintenance" ? "maint" : n.status === "offline" ? "offline" : "";
          const suffix = n.status === "maintenance" ? " · 维护" : n.status === "offline" ? " · 已停用" : "";
          return `<span class="node-chip ${cls}">${flagIcon(n.regionCode)}<span>${escapeHtml(n.name)}${suffix}</span></span>`;
        }).join("") || '<span style="font-size:12px;color:var(--lg-subtle);">未分配节点</span>'}
      </div>
      <div style="font-size:12px;font-weight:600;color:var(--lg-muted);margin-bottom:8px;">已绑定 Mac 设备（${devs.length} / ${acc.maxDevices}）</div>
      <div style="display:flex;flex-direction:column;gap:8px;">
        ${devs.length ? devs.map((d) => `
          <div class="detail-device-card">
            <div style="min-width:0;">
              <div style="font-size:13px;font-weight:600;">${escapeHtml(d.deviceName || "macOS Device")}</div>
              <div class="mono" style="font-size:11.5px;color:var(--lg-muted);">${escapeHtml(d.tunnelIP || "-")}/32 · ${escapeHtml(formatRelativeTime(d.lastSeenAt))}</div>
            </div>
            <button type="button" class="lg-button" data-size="sm" data-destructive="true" data-detail-revoke="${escapeHtml(acc.id)}|${escapeHtml(d.id)}">撤销</button>
          </div>
        `).join("") : '<div style="font-size:12.5px;color:var(--lg-subtle);padding:8px 0;">尚无设备登录，首次登录将自动签发独立隧道 IP。</div>'}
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
    try {
      const content = (await file.text()).replace(/^\uFEFF/, "").trim();
      if (!content) return;
      nodeWgInput.value = content;
      syncExportWgButton();

      const parsed = parseWireGuardConfText(content);
      const hostEl = document.getElementById("node-endpoint-host");
      const portEl = document.getElementById("node-endpoint-port");
      const exitEl = document.getElementById("node-exit-ip");
      const nameEl = document.getElementById("node-name");
      const regionEl = document.getElementById("node-region");

      if (parsed.endpointHost && !hostEl.value.trim()) hostEl.value = parsed.endpointHost;
      if (parsed.endpointPort && !portEl.value.trim()) portEl.value = parsed.endpointPort;
      if (parsed.exitIP && !exitEl.value.trim()) exitEl.value = parsed.exitIP;
      if (!nameEl.value.trim()) {
        nameEl.value = file.name.replace(/\.[^.]+$/, "");
      }
      const guessed = guessRegionFromText(file.name);
      if (guessed && regionEl.querySelector(`option[value="${guessed}"]`)) {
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
    document.getElementById("node-endpoint-host").value = isEdit ? (existingNode.endpointHost || "") : (prefill?.endpointHost || "");
    document.getElementById("node-endpoint-port").value = isEdit && existingNode.endpointPort ? String(existingNode.endpointPort) : (prefill?.endpointPort ? String(prefill.endpointPort) : "");
    document.getElementById("node-latency").value = isEdit && existingNode.latencyMs !== null && existingNode.latencyMs !== undefined ? String(existingNode.latencyMs) : "";
    document.getElementById("node-sort").value = isEdit ? String(existingNode.sortOrder ?? 10) : String((state.nodes.length + 1) * 10);

    document.getElementById("node-relay-host").value = existingNode?.relay?.host || "";
    document.getElementById("node-relay-user").value = existingNode?.relay?.user || "";
    document.getElementById("node-relay-port").value = existingNode?.relay?.port ? String(existingNode.relay.port) : "";
    relayDetailsEl.open = Boolean(existingNode?.relay?.host);

    nodeWgInput.value = existingNode?.wireGuardConfig || "";
    nodeExtraInput.value = existingNode?.extraProxiesYAML || "";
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
        if (document.getElementById("node-editing-id").value === existingNode.id && res?.node) {
          nodeWgInput.value = res.node.wireGuardConfig || "";
          nodeExtraInput.value = res.node.extraProxiesYAML || "";
          if (res.node.endpointHost) document.getElementById("node-endpoint-host").value = res.node.endpointHost;
          if (res.node.endpointPort) document.getElementById("node-endpoint-port").value = String(res.node.endpointPort);
          if (res.node.relay) {
            editingNodeHadRelay = true;
            document.getElementById("node-relay-host").value = res.node.relay.host || "";
            document.getElementById("node-relay-user").value = res.node.relay.user || "";
            document.getElementById("node-relay-port").value = res.node.relay.port ? String(res.node.relay.port) : "";
            relayDetailsEl.open = true;
          }
          syncExportWgButton();
        }
      } catch (_) {
        // Keep form editable even if fetch fails
      } finally {
        nodeWgInput.classList.remove("is-loading");
        nodeExtraInput.classList.remove("is-loading");
        nodeWgInput.placeholder = "[Interface]\nPrivateKey = ...\n[Peer]\nPublicKey = ...\nEndpoint = ...";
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
    if ((relayHost && !relayUser) || (!relayHost && relayUser)) {
      nodeFormError.textContent = "SSH 中继需同时填写主机与用户名。";
      return;
    }
    if (!editingId && !wireGuardConfig && !extraProxiesYAML && state.mode !== "demo") {
      nodeFormError.textContent = "请提供 WireGuard 配置或附加代理 YAML。";
      return;
    }

    const relayObj = relayHost && relayUser ? { host: relayHost, user: relayUser, port: relayPort } : null;
    const submitBtn = document.getElementById("node-submit-btn");
    setButtonLoading(submitBtn, true, editingId ? "保存中…" : "创建中…");

    try {
      if (editingId) {
        const payload = {
          name,
          regionCode,
          serverLabel,
          status,
          exitIP,
          endpointHost: endpointHost || null,
          endpointPort,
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
            Object.assign(target, { name, regionCode, serverLabel, status, exitIP, endpointHost, endpointPort, latencyMs, sortOrder, relay: relayObj });
            if (wireGuardConfig) { target.hasWireGuard = true; target.wireGuardConfig = wireGuardConfig; }
            if (extraProxiesYAML) { target.hasExtraProxies = true; target.extraProxiesYAML = extraProxiesYAML; }
            affectedCount = bumpLocalSyncForNode(editingId);
            pushDemoAudit("admin.node_updated", "node", target.id, { name, status, changedFields: ["config"], affectedUsers: affectedCount });
          }
        } else {
          const res = await apiRequest(`/api/v1/admin/nodes/${encodeURIComponent(editingId)}`, {
            method: "PATCH",
            body: payload
          });
          if (res?.node) {
            const idx = state.nodes.findIndex((n) => n.id === editingId);
            if (idx >= 0) state.nodes[idx] = res.node;
          }
          const localAffected = bumpLocalSyncForNode(editingId);
          affectedCount = typeof res?.affectedUsers === "number" ? res.affectedUsers : localAffected;
        }
        closeDialogSmooth(nodeDialog);
        renderAll();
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
            assignedCount: 0
          });
          pushDemoAudit("admin.node_created", "node", newId, { name, regionCode, status });
        } else {
          const res = await apiRequest("/api/v1/admin/nodes", {
            method: "POST",
            body: payload
          });
          if (res?.node) state.nodes.push(res.node);
        }
        closeDialogSmooth(nodeDialog);
        renderAll();
        notify(`已新增服务器「${name}」`);
      }
    } catch (err) {
      nodeFormError.textContent = err.message || "保存节点失败";
    } finally {
      setButtonLoading(submitBtn, false);
    }
  });

  // ================================================================
  // Admin Sessions & Hot Cache Controls
  // ================================================================
  async function loadAdminOps(silent = true) {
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
      return;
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
      state.adminSessions = Array.isArray(sessRes?.sessions) ? sessRes.sessions : [];
      state.cacheStats = cacheRes || null;
      renderAdminSessions();
      renderCacheStats();
    } catch (err) {
      if (!silent && err.status !== 401) notify(err.message || "加载会话与缓存失败");
    } finally {
      if (!silent) {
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
  let deployScriptReqSeq = 0;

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
      if (reqSeq !== deployScriptReqSeq) return;
      if (res?.script) {
        deployFilenameEl.textContent = res.filename || safeName;
        deployScriptOut.value = res.script;
      }
    } catch (err) {
      if (reqSeq !== deployScriptReqSeq) return;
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
    clearTimeout(deployRefreshTimer);
    activeDeployStoredNodeId = isStoredNode && node?.id ? node.id : null;
    const nextIdx = state.nodes.length + 1;
    const defaultPrefix = `10.66.${66 + nextIdx}`;
    deployNameEl.value = node?.name || `节点 ${nextIdx}`;
    deployRegionEl.value = node?.regionCode && deployRegionEl.querySelector(`option[value="${node.regionCode}"]`) ? node.regionCode : "SG";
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
  [deployNameEl, deployRegionEl, deployLabelEl, deployNodeIdEl, deployPortEl, deploySubnetEl, deployHostEl].forEach((el) => {
    el.addEventListener("input", () => {
      deployEnrollBadge.hidden = true;
      scheduleRefreshDeployScript();
    });
  });

  issueEnrollBtn.addEventListener("click", async () => {
    clearTimeout(deployRefreshTimer);
    deployScriptReqSeq += 1;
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
      if (res?.script) {
        deployNodeIdEl.value = res.nodeId || deployNodeIdEl.value;
        deployFilenameEl.textContent = res.filename || deployFilenameEl.textContent;
        deployScriptOut.value = res.script;
        deployEnrollBadge.hidden = false;
        notify("已签发 10 分钟一次性自动注册脚本");
      }
    } catch (err) {
      if (err.status !== 401) notify(err.message || "签发自动注册脚本失败");
    } finally {
      deployScriptOut.classList.remove("is-loading");
      setButtonLoading(issueEnrollBtn, false);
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

  function openConfirmDialog({ title, message, note, confirmText, onConfirm }) {
    document.getElementById("confirm-dialog-title").textContent = title || "确认操作";
    document.getElementById("confirm-dialog-message").textContent = message || "";
    document.getElementById("confirm-dialog-note").textContent = note || "";
    confirmOkBtn.textContent = confirmText || "确认";
    confirmOkBtn.disabled = false;
    state.pendingConfirm = onConfirm;
    confirmDialog.showModal();
    // Safe focus explicitly lands on Cancel to avoid accidental Enter confirmation
    requestAnimationFrame(() => confirmCancelBtn.focus());
  }

  confirmCancelBtn.addEventListener("click", () => {
    state.pendingConfirm = null;
    closeDialogSmooth(confirmDialog);
  });

  confirmOkBtn.addEventListener("click", async () => {
    const fn = state.pendingConfirm;
    if (!fn) {
      closeDialogSmooth(confirmDialog);
      return;
    }
    setButtonLoading(confirmOkBtn, true, "处理中…");
    try {
      await fn();
      state.pendingConfirm = null;
      closeDialogSmooth(confirmDialog);
    } catch (err) {
      if (err.status !== 401) notify(err.message || "操作失败");
    } finally {
      setButtonLoading(confirmOkBtn, false);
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
        const trig = document.querySelector(`[data-menu-trigger="${openMenu}"]`);
        if (menu) {
          menu.classList.add("open");
          trig?.setAttribute("aria-expanded", "true");
          positionMenuCard(menu, trig);
        }
      }
      const modal = params.get("modal");
      if (modal === "add") openAccountDialog(null);
      if (modal === "admin") openAdminDialog(null);
      if (modal === "node") openNodeDialog(null);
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
        if (authed) {
          switchTab(state.activeTab);
          showScreen("console");
        } else {
          showScreen("login");
        }
      } catch (err) {
        if (err && (err.status === 401 || err.status === 403)) {
          clearSessionAndReturnToLogin("");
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
      state.currentUser = null;
      showScreen("login");
    }
  });

  window.addEventListener("hashchange", () => {
    applyHashIfPreview();
  });

  init();
})();
