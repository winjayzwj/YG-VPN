import { api } from './api.js'
import {
  modes, origins, actions, kinds, colors, bytes, rateText, networkOptions,
  snapshotRules, latencyText, latencyLevel, importContent, exportFile, importBatches,
  resolveRoute, connectionLabel, needsTakeoverWarning, buildTakeoverPatch, proxyShellCommand,
  createTelemetryBuffer, debounce
} from './model.js'

const $ = id => document.getElementById(id)
const node = (tag, text, cls) => {
  const element = document.createElement(tag)
  if (text !== undefined) element.textContent = text
  if (cls) element.className = cls
  return element
}
const setText = (el, text) => {
  const next = String(text ?? '')
  if (el && el.textContent !== next) el.textContent = next
}
const optionList = (select, choices) => select.replaceChildren(...Object.entries(choices).map(([value, text]) => new Option(text, value)))

const pageTitles = {
  overview: '概览',
  library: '节点库',
  subscriptions: '订阅',
  policies: '分流规则',
  engine: '代理与诊断',
  account: '账号',
  settings: '设置'
}
const icons = {
  overview: 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  library: 'M3 5h18v5H3z M3 14h18v5H3z M6 7.5h1 M6 16.5h1',
  subscriptions: 'm3 6 9-4 9 4-9 4z M3 11l9 4 9-4 M3 16l9 4 9-4',
  policies: 'M7 5v14 M7 13c0-5 10-1 10-8 M5 3h4v4H5z M15 3h4v4h-4z M5 17h4v4H5z',
  engine: 'M2 12h5l3-8 4 16 3-8h5',
  account: 'M16 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0 M4 21v-2c0-7 16-7 16 0v2',
  settings: 'M3 6h7m5 0h6M3 12h2m5 0h11M3 18h10m5 0h3 M10 4v4h5V4z M5 10v4h5v-4z M13 16v4h5v-4z'
}
for (const link of document.querySelectorAll('nav a')) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg')
  const path = document.createElementNS(svg.namespaceURI, 'path')
  path.setAttribute('d', icons[link.dataset.icon])
  svg.setAttribute('viewBox', '0 0 24 24')
  svg.setAttribute('aria-hidden', 'true')
  svg.append(path)
  link.prepend(svg)
}

const network = $('network-form'), policy = $('policy-form'), ruleForm = $('rule-form'), importer = $('import-form')
optionList(policy.elements.mode, modes)
optionList(policy.elements.ruleSource, origins)
optionList(policy.elements.fallback, actions)
optionList(ruleForm.elements.kind, kinds)
optionList(ruleForm.elements.action, actions)

let state = null, stateRequest = 0, appliedRequest = 0, page = '', quit = false
let sourceStamp = '', ruleStamp = '', selectStamp = '', settingsStamp = '', prefsStamp = '', updateStamp = ''
let messageTimer, actionHandler, ruleEdit, moduleCleanup, navigation = 0
let shellFormat = 'cmd', chartFrame = 0, pollTimer = 0, lastLatencySampleAt = 0
let telemetryRev = 0, chartsDirty = true, lastChartSig = '', editDialogSeq = 0, prevAccountKey = ''
const latency = new Map()
const dirty = new Set()
const takeoverButtons = ['toggle-tun', 'toggle-sysproxy', 'banner-enable-tun', 'banner-enable-sysproxy']
const telemetry = createTelemetryBuffer({ maxThroughput: 60, maxLatency: 46 })

const byId = id => state?.sources.find(source => source.id === id)
const active = () => byId(state?.selected)
const errorMessage = e => e instanceof Error ? e.message : '操作失败，请重试。'

function showError(err) {
  const target = document.querySelector('dialog[open] .issue') || $('error')
  delete target.dataset.source
  target.textContent = errorMessage(err)
  target.hidden = false
}
function placeNotice() {
  const notice = $('notice')
  const host = document.querySelector('dialog[open]') || document.body
  if (notice.parentElement !== host) host.append(notice)
}
function tell(text) {
  clearTimeout(messageTimer)
  placeNotice()
  $('notice').textContent = text
  messageTimer = setTimeout(() => { $('notice').textContent = '' }, 4200)
}
function run(control, fn) {
  if (control?.dataset.pending) return
  if (control) { control.dataset.pending = 'true'; control.disabled = true }
  $('error').hidden = true
  document.querySelectorAll('.issue').forEach(p => { p.textContent = '' })
  return Promise.resolve().then(fn).catch(showError).finally(() => {
    if (control) { delete control.dataset.pending; control.disabled = false }
    renderTelemetry()
    syncActiveSelect()
  })
}
function onButton(id, fn) { $(id).addEventListener('click', e => run(e.currentTarget, fn)) }
function button(text, fn, cls) {
  const b = node('button', text, cls)
  b.type = 'button'
  b.addEventListener('click', () => run(b, fn))
  return b
}
function bindForm(form, fn) {
  form.addEventListener('submit', e => { e.preventDefault(); run(e.submitter || form.querySelector('[type=submit]'), fn) })
}
function action(title, message, confirmText, handler, initialName) {
  const form = $('action-form')
  form.reset()
  form.querySelector('.issue').textContent = ''
  $('action-title').textContent = title
  $('action-message').textContent = message
  $('action-ok').textContent = confirmText
  $('rename-label').hidden = initialName === undefined
  form.elements.name.required = initialName !== undefined
  form.elements.name.value = initialName || ''
  actionHandler = handler
  $('action-dialog').showModal()
  if (initialName !== undefined) form.elements.name.select()
}
bindForm($('action-form'), async () => {
  if (await actionHandler($('action-form').elements.name.value.trim()) !== false) $('action-dialog').close()
})
for (const dialog of document.querySelectorAll('dialog')) {
  dialog.addEventListener('cancel', e => { if (dialog.querySelector('[data-pending]')) e.preventDefault() })
  dialog.addEventListener('close', placeNotice)
  dialog.querySelector('[data-close]').onclick = () => { if (!dialog.querySelector('[data-pending]')) dialog.close() }
}

function formatUptime(startedAt, connected) {
  if (!connected || !startedAt) return '—'
  const elapsed = Math.floor((Date.now() - Date.parse(startedAt)) / 1000)
  if (!Number.isFinite(elapsed) || elapsed < 0) return '—'
  const h = Math.floor(elapsed / 3600)
  const m = Math.floor(elapsed / 60) % 60
  const s = elapsed % 60
  return (h > 0 ? h + ' 小时 ' : '') + m + ' 分 ' + s + ' 秒'
}

function formatPortsDetail(s, t) {
  const mixed = (t?.running && t.mixedPort) || (s?.proxyEnabled && s.mixedPort) || 0
  const http = (t?.running && t.httpPort) || (s?.proxyEnabled && s.httpPort) || 0
  const socks = (t?.running && t.socksPort) || (s?.proxyEnabled && s.socksPort) || 0
  const parts = [
    mixed ? '混合 ' + mixed : '',
    http ? 'HTTP ' + http : '',
    socks ? 'SOCKS5 ' + socks : ''
  ].filter(Boolean)
  if (!parts.length) return s?.proxyEnabled ? '未配置本地代理端口' : '本地代理已关闭'
  return parts.join(' · ')
}

function updateTakeoverPill(id, { live, enabled, liveSub, armedSub, offSub }) {
  const pill = $(id)
  const sub = $(id === 'toggle-tun' ? 'tun-pill-sub' : 'sysproxy-pill-sub')
  const badge = $(id === 'toggle-tun' ? 'tun-pill-badge' : 'sysproxy-pill-badge')
  const visualState = live ? 'live' : enabled ? 'armed' : 'off'
  if (pill.dataset.state !== visualState) pill.dataset.state = visualState
  pill.setAttribute('aria-pressed', String(live || enabled))
  setText(sub, live ? liveSub : enabled ? armedSub : offSub)
  setText(badge, live ? '已接管' : enabled ? '待连接' : '未开启')
}

function renderShellCommand() {
  if (!state) return
  const cmd = proxyShellCommand(state.settings, state.traffic, shellFormat)
  setText($('shell-cmd-preview'), cmd || '请先启用混合或 HTTP 代理端口')
  $('copy-shell').disabled = quit || !cmd || !!$('copy-shell').dataset.pending
}

// High-frequency telemetry path: updates only text nodes, states, and canvases (never destroys form/list DOM).
function renderTelemetry() {
  if (!state) return
  const current = active(), s = state.settings, traffic = state.traffic || {}
  const connected = Boolean(state.connected) && !quit
  const pending = !connected && state.wanted && state.autoReconnect
  const status = quit ? '应用已退出' : pending ? '等待重连' : connectionLabel(connected, traffic)

  const verified = status === '已连接'
  if (document.body.dataset.connected !== String(verified)) document.body.dataset.connected = String(verified)
  setText($('side-status'), status)
  setText($('connection'), status)
  setText($('version'), state.version ? 'v' + state.version + ' · Windows' : 'Windows')
  setText($('active-name'), current?.name || (state.sources.length ? '请选择线路' : '导入配置或登录账号以选择线路'))

  const modeName = modes[s.mode === 'global' ? 'all' : s.mode] || '—'
  setText($('mode-label'), modeName)
  const heroMode = $('hero-mode-pill')
  heroMode.hidden = modeName === '—'
  setText(heroMode, modeName)

  const connectBtn = $('connect')
  setText(connectBtn, connected ? '断开连接' : pending ? '取消重连' : '连接')
  connectBtn.disabled = quit || (!current && !connected) || !!connectBtn.dataset.pending
  $('reconnect').hidden = !connected || quit
  $('probe').disabled = quit || !current || !!$('probe').dataset.pending

  // Dual takeover pills & amber no-takeover banner
  const tunLive = connected && Boolean(traffic.tun)
  const sysLive = connected && Boolean(traffic.systemProxy)
  updateTakeoverPill('toggle-tun', {
    live: tunLive,
    enabled: Boolean(s.tunEnabled),
    liveSub: 'TUN 运行中 · 点击恢复原模式',
    armedSub: '待连接 · 点击恢复原模式',
    offSub: '未开启 · 点击一键接管'
  })
  updateTakeoverPill('toggle-sysproxy', {
    live: sysLive,
    enabled: !connected && Boolean(s.systemProxyEnabled),
    liveSub: '已接管浏览器与系统代理应用',
    armedSub: '连接后按代理归属决定是否接管',
    offSub: connected && s.systemProxyEnabled ? '已让出 · 点击重新接管' : '未开启 · 点击切换系统代理'
  })

  const showWarning = !quit && needsTakeoverWarning({ connected, traffic, settings: s })
  $('no-takeover-banner').hidden = !showWarning
  const switching = takeoverButtons.some(id => $(id).dataset.pending)
  for (const id of takeoverButtons) $(id).disabled = quit || switching

  // Rates, totals, latency, exit IP, uptime
  setText($('rx-rate'), rateText(traffic.rxRate, connected))
  setText($('tx-rate'), rateText(traffic.txRate, connected))
  setText($('down'), bytes(traffic.downloadBytes ?? traffic.rxBytes))
  setText($('up'), bytes(traffic.uploadBytes ?? traffic.txBytes))

  const stats = telemetry.summary()
  const rawMs = connected
    ? (Number.isFinite(traffic.latencyMS) ? traffic.latencyMS : undefined)
    : (latency.get(current?.id) ?? current?.latencyMs)
  const latEl = $('latency')
  setText(latEl, latencyText(rawMs))
  const lvl = latencyLevel(rawMs)
  if (latEl.dataset.level !== lvl) latEl.dataset.level = lvl

  setText($('latency-avg'), stats.avgLatency != null ? stats.avgLatency + ' ms' : '—')
  setText($('latency-range'), stats.minLatency != null ? `${stats.minLatency}–${stats.maxLatency} ms` : '—')
  const timeoutEl = $('latency-timeouts')
  setText(timeoutEl, String(stats.timeouts))
  timeoutEl.style.color = stats.timeouts > 0 ? 'var(--danger)' : ''

  setText($('exit-ip'), connected && traffic.exitVerified && traffic.exitIP ? traffic.exitIP : '—')
  setText($('uptime'), formatUptime(traffic.startedAt, connected))

  const port = (connected && (traffic.mixedPort || traffic.httpPort || traffic.socksPort))
    || (s.proxyEnabled && (s.mixedPort || s.httpPort || s.socksPort))
  setText($('endpoint'), port ? '127.0.0.1:' + port : '—')
  $('copy-address').disabled = quit || !port || !!$('copy-address').dataset.pending
  $('proxy-listen-badge').hidden = !(connected && port)
  setText($('proxy-ports-detail'), formatPortsDetail(s, traffic))
  renderShellCommand()

  if (page === 'overview') scheduleChartsDraw()
}

// Low-frequency structural sync: never touches focused inputs/selects during background polls.
function syncActiveSelect(fromPoll = false) {
  if (!state) return
  const select = $('active-select')
  const isFocused = document.activeElement === select
  const stamp = state.sources.map(src => src.id + '\x1f' + (src.name || '')).join('\x1e')
  if (selectStamp !== stamp && !(fromPoll && isFocused)) {
    select.replaceChildren(
      new Option(state.sources.length ? '选择节点' : '暂无节点', ''),
      ...state.sources.map(src => new Option(src.name || src.id, src.id))
    )
    select.firstElementChild.disabled = true
    selectStamp = stamp
  }
  if (!(fromPoll && isFocused)) {
    const nextVal = state.selected || ''
    if (select.value !== nextVal) select.value = nextVal
  }
  select.disabled = quit || !state.sources.length || !!select.dataset.pending
}

// Canvas drawing helpers: resolve CSS light-dark() custom properties via a mounted probe
// so Canvas 2D strokeStyle/fillStyle/addColorStop always receive concrete rgb(...) values.
let paletteCacheKey = '', paletteCache = null, colorProbe = null
function ensureColorProbe() {
  if (colorProbe) return colorProbe
  colorProbe = document.createElement('span')
  colorProbe.setAttribute('aria-hidden', 'true')
  colorProbe.style.cssText = 'position:fixed;width:0;height:0;overflow:hidden;pointer-events:none;visibility:hidden'
  document.body.append(colorProbe)
  return colorProbe
}
function resolveCssColor(varName, fallback) {
  const probe = ensureColorProbe()
  probe.style.color = `var(${varName})`
  const resolved = getComputedStyle(probe).color
  return resolved && resolved.startsWith('rgb') ? resolved : fallback
}
function withAlpha(rgb, alpha) {
  const match = /^rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)/.exec(rgb)
  if (!match) return rgb
  return `rgba(${match[1]}, ${match[2]}, ${match[3]}, ${alpha})`
}
function readCanvasPalette() {
  const dark = typeof window.matchMedia === 'function' && window.matchMedia('(prefers-color-scheme: dark)').matches
  const key = `${document.documentElement.dataset.mode || ''}|${document.documentElement.dataset.color || ''}|${dark}`
  if (paletteCache && paletteCacheKey === key) return paletteCache
  paletteCacheKey = key
  paletteCache = {
    accent: resolveCssColor('--accent', dark ? 'rgb(59, 147, 255)' : 'rgb(10, 102, 230)'),
    upload: resolveCssColor('--upload-cyan', dark ? 'rgb(34, 211, 238)' : 'rgb(8, 145, 178)'),
    good: resolveCssColor('--good', dark ? 'rgb(51, 212, 153)' : 'rgb(23, 122, 66)'),
    amber: resolveCssColor('--amber', dark ? 'rgb(251, 191, 36)' : 'rgb(180, 83, 9)'),
    danger: resolveCssColor('--danger', dark ? 'rgb(248, 113, 113)' : 'rgb(199, 41, 41)'),
    ink: resolveCssColor('--ink', dark ? 'rgb(239, 243, 248)' : 'rgb(20, 27, 38)'),
    muted: resolveCssColor('--muted', dark ? 'rgb(154, 166, 181)' : 'rgb(89, 101, 116)'),
    subtle: resolveCssColor('--subtle', dark ? 'rgb(124, 136, 152)' : 'rgb(122, 134, 150)')
  }
  return paletteCache
}

function sizeCanvas(canvas) {
  const rect = canvas.getBoundingClientRect()
  const w = Math.floor(rect.width), h = Math.floor(rect.height)
  if (w < 8 || h < 8) return null
  const dpr = Math.min(window.devicePixelRatio || 1, 2.5)
  const pw = Math.round(w * dpr), ph = Math.round(h * dpr)
  if (canvas.width !== pw || canvas.height !== ph) {
    canvas.width = pw
    canvas.height = ph
  }
  const ctx = canvas.getContext('2d')
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
  ctx.clearRect(0, 0, w, h)
  return { ctx, w, h }
}

function drawAreaSeries(ctx, w, h, values, maxY, color, topAlpha, lineWidth) {
  const count = values.length
  if (!count || maxY <= 0) return
  const slots = Math.max(59, count - 1)
  const stepX = w / slots
  const startX = w - (count - 1) * stepX
  const bottomY = h - 1.5
  const usableH = Math.max(6, h - 10)
  const points = values.map((val, idx) => {
    const clamped = Math.min(Math.max(0, val), maxY)
    return {
      x: startX + idx * stepX,
      y: bottomY - (clamped / maxY) * usableH
    }
  })

  ctx.save()
  ctx.beginPath()
  if (points.length === 1) {
    const p = points[0]
    ctx.moveTo(Math.max(0, p.x - Math.max(6, stepX)), p.y)
    ctx.lineTo(p.x, p.y)
  } else {
    ctx.moveTo(points[0].x, points[0].y)
    for (let i = 1; i < points.length; i++) {
      const prev = points[i - 1], curr = points[i]
      const midX = (prev.x + curr.x) * 0.5
      ctx.bezierCurveTo(midX, prev.y, midX, curr.y, curr.x, curr.y)
    }
  }

  ctx.strokeStyle = color
  ctx.lineWidth = lineWidth
  ctx.lineCap = 'round'
  ctx.lineJoin = 'round'
  ctx.stroke()

  const last = points[points.length - 1]
  const firstX = points.length === 1 ? Math.max(0, points[0].x - Math.max(6, stepX)) : points[0].x
  ctx.lineTo(last.x, h)
  ctx.lineTo(firstX, h)
  ctx.closePath()
  const grad = ctx.createLinearGradient(0, 0, 0, h)
  grad.addColorStop(0, withAlpha(color, topAlpha))
  grad.addColorStop(1, withAlpha(color, 0.01))
  ctx.fillStyle = grad
  ctx.fill()
  ctx.restore()
}

function drawThroughputChart(palette) {
  const canvas = $('throughput-canvas')
  const surface = sizeCanvas(canvas)
  const connected = Boolean(state?.connected) && !quit
  const down = telemetry.downHistory, up = telemetry.upHistory
  const peak = telemetry.summary().peakRate

  const peakEl = $('throughput-peak')
  const emptyEl = $('throughput-empty')
  peakEl.hidden = !(peak > 0)
  if (peak > 0) setText(peakEl, '峰值 ' + bytes(peak) + '/s')
  emptyEl.hidden = connected || down.length > 0

  if (!surface) return
  const { ctx, w, h } = surface

  // Horizontal dashed reference lines
  ctx.save()
  ctx.strokeStyle = palette.ink
  ctx.globalAlpha = 0.08
  ctx.lineWidth = 0.8
  ctx.setLineDash([3, 3])
  for (const frac of [0.26, 0.62]) {
    const y = Math.round(h * frac) + 0.5
    ctx.beginPath()
    ctx.moveTo(0, y)
    ctx.lineTo(w, y)
    ctx.stroke()
  }
  ctx.setLineDash([])
  ctx.globalAlpha = 0.12
  ctx.beginPath()
  ctx.moveTo(0, h - 0.5)
  ctx.lineTo(w, h - 0.5)
  ctx.stroke()
  ctx.restore()

  const maxY = Math.max(peak * 1.15, 16384)
  drawAreaSeries(ctx, w, h, up, maxY, palette.upload, 0.2, 1.35)
  drawAreaSeries(ctx, w, h, down, maxY, palette.accent, 0.26, 1.8)
}

function drawRoundedBar(ctx, x, y, width, height, radius) {
  const r = Math.min(radius, width * 0.5, height * 0.5)
  ctx.beginPath()
  ctx.moveTo(x + r, y)
  ctx.arcTo(x + width, y, x + width, y + height, r)
  ctx.arcTo(x + width, y + height, x, y + height, r)
  ctx.arcTo(x, y + height, x, y, r)
  ctx.arcTo(x, y, x + width, y, r)
  ctx.closePath()
  ctx.fill()
}

function drawLatencyChart(palette) {
  const canvas = $('latency-canvas')
  const surface = sizeCanvas(canvas)
  const samples = telemetry.latencySamples
  const emptyEl = $('latency-empty')
  emptyEl.hidden = samples.length > 0

  if (!surface) return
  const { ctx, w, h } = surface
  const slotCount = 46
  const recent = samples.slice(-slotCount)
  let maxObserved = 0
  for (const v of recent) if (v != null && v > maxObserved) maxObserved = v
  const scaleMax = Math.max(240, Math.ceil(maxObserved * 1.15))
  const bottomY = h - 2
  const usableH = Math.max(8, h - 12)

  // 120ms dashed reference line
  const threshY = bottomY - (120 / scaleMax) * usableH
  if (threshY >= 4 && threshY <= bottomY - 4) {
    ctx.save()
    ctx.strokeStyle = palette.ink
    ctx.globalAlpha = 0.14
    ctx.lineWidth = 0.8
    ctx.setLineDash([3, 3])
    ctx.beginPath()
    ctx.moveTo(0, threshY)
    ctx.lineTo(w, threshY)
    ctx.stroke()
    ctx.setLineDash([])
    if (recent.length > 0) {
      ctx.globalAlpha = 0.72
      ctx.fillStyle = palette.muted
      ctx.font = '500 9.5px "YG Mono", Consolas, monospace'
      ctx.textAlign = 'right'
      ctx.textBaseline = 'bottom'
      ctx.fillText('120ms', w - 2, Math.max(10, threshY - 2))
    }
    ctx.restore()
  }

  const spacing = 2
  const barWidth = Math.max(2, (w - (slotCount - 1) * spacing) / slotCount)
  const leading = Math.max(0, slotCount - recent.length)

  ctx.save()
  ctx.lineWidth = 1.4
  ctx.lineCap = 'round'
  for (let slot = 0; slot < slotCount; slot++) {
    const x = slot * (barWidth + spacing)
    if (slot < leading) {
      ctx.fillStyle = palette.ink
      ctx.globalAlpha = 0.08
      drawRoundedBar(ctx, x, bottomY - 3, barWidth, 3, 1.5)
      continue
    }
    const ms = recent[slot - leading]
    if (ms != null) {
      const ratio = Math.min(1, Math.max(0, ms / scaleMax))
      const barH = Math.max(3.5, ratio * usableH)
      const lvl = latencyLevel(ms)
      ctx.fillStyle = lvl === 'fast' ? palette.good : lvl === 'moderate' ? palette.amber : palette.ink
      ctx.globalAlpha = 0.88
      drawRoundedBar(ctx, x, bottomY - barH, barWidth, barH, Math.min(2, barWidth * 0.45))
    } else {
      // Timeout bar + red cross mark
      const barH = Math.min(usableH * 0.44, 22)
      ctx.fillStyle = palette.danger
      ctx.globalAlpha = 0.18
      drawRoundedBar(ctx, x, bottomY - barH, barWidth, barH, 1.5)
      ctx.globalAlpha = 1
      ctx.strokeStyle = palette.danger
      const cx = x + barWidth * 0.5
      const cy = bottomY - barH * 0.5
      const arm = Math.max(1.8, Math.min(3.2, barWidth * 0.42))
      ctx.beginPath()
      ctx.moveTo(cx - arm, cy - arm)
      ctx.lineTo(cx + arm, cy + arm)
      ctx.moveTo(cx + arm, cy - arm)
      ctx.lineTo(cx - arm, cy + arm)
      ctx.stroke()
    }
  }
  ctx.restore()
}

function scheduleChartsDraw(force = false) {
  if (force) chartsDirty = true
  if (chartFrame || page !== 'overview') return
  chartFrame = requestAnimationFrame(() => {
    chartFrame = 0
    if (page !== 'overview') return
    const dark = typeof window.matchMedia === 'function' && window.matchMedia('(prefers-color-scheme: dark)').matches
    const sig = `${telemetryRev}|${Boolean(state?.connected) && !quit}|${document.documentElement.dataset.mode || ''}|${document.documentElement.dataset.color || ''}|${dark}`
    if (!chartsDirty && sig === lastChartSig) return
    chartsDirty = false
    lastChartSig = sig
    const palette = readCanvasPalette()
    drawThroughputChart(palette)
    drawLatencyChart(palette)
  })
}

async function refresh({ fromPoll = false } = {}) {
  const seq = ++stateRequest
  const next = await api('/api/state')
  if (seq < appliedRequest || quit) return state
  if (!next || !next.settings || (next.sources != null && !Array.isArray(next.sources))) throw Error('本机状态格式无效。')
  next.sources ??= []
  appliedRequest = seq
  const prevConnected = Boolean(state?.connected)
  const prevStartedAt = state?.traffic?.startedAt || ''
  state = next
  const validIds = new Set(next.sources.map(s => s.id))
  for (const id of latency.keys()) if (!validIds.has(id)) latency.delete(id)
  const accountKey = next.sources.filter(s => s.readOnly).map(s => s.id).sort().join('\x1f')
  if (prevAccountKey && prevAccountKey !== accountKey) {
    searchSources.value = ''
    batchFilter.value = ''
    groupFilter.value = ''
    sourceStamp = ''
  }
  prevAccountKey = accountKey

  // Push telemetry sample on polls or connection state transitions
  const now = Date.now()
  const traffic = next.traffic || {}
  const sessionChanged = prevConnected !== Boolean(next.connected) || prevStartedAt !== (traffic.startedAt || '')
  if (fromPoll || sessionChanged || !telemetry.downHistory.length) {
    const shouldSampleLatency = Boolean(next.connected) && (now - lastLatencySampleAt >= 2800 || sessionChanged)
    if (shouldSampleLatency && Number.isFinite(traffic.latencyMS) && traffic.latencyMS !== 0) {
      lastLatencySampleAt = now
    }
    telemetry.pushSample({
      connected: Boolean(next.connected) && !quit,
      rxRate: traffic.rxRate,
      txRate: traffic.txRate,
      latencyMS: traffic.latencyMS,
      startedAt: traffic.startedAt,
      recordLatency: shouldSampleLatency
    })
    telemetryRev++
  }

  if (next.update?.version && !quit) displayUpdate(next.update)
  for (const section of [$('overview'), $('library'), $('settings'), $('policies')]) section.inert = false
  if ($('error').dataset.source === 'poll') { $('error').hidden = true; delete $('error').dataset.source }

  // Layer 1: High-frequency telemetry & lightweight text updates
  renderTelemetry()

  // Layer 2: Low-frequency structural updates (guarded by stamps & focus checks)
  syncActiveSelect(fromPoll)
  syncForms(fromPoll)
  if (page === 'library') renderLibrary()
  if (page === 'policies') renderRules()
  return state
}

async function saveSettings(patch) {
  await api('/api/settings', patch)
  await refresh()
}

async function toggleTakeover(kind, enableOnly = false) {
  if (!state) return
  renderTelemetry()
  const currentEnabled = kind === 'tun' ? state.settings.tunEnabled
    : state.connected ? state.traffic.systemProxy : state.settings.systemProxyEnabled
  const target = enableOnly ? true : !currentEnabled
  if (enableOnly && currentEnabled) {
    const live = kind === 'tun' ? Boolean(state.traffic?.tun) : Boolean(state.traffic?.systemProxy)
    if (live) return
  }
  if (kind === 'tun' && target && !state.settings.tunEnabled) {
    await api('/api/elevate', {})
  }
  await saveSettings(buildTakeoverPatch(kind, target))
  if (!state.connected) tell('已保存。连接时优先保留其他软件的系统代理。')
  else if (state.traffic.tun) tell('已切换至 TUN 透明代理')
  else if (state.traffic.systemProxy) tell('Windows 系统代理已启用')
  else tell('当前仅使用本地端口')
}

onButton('toggle-tun', () => toggleTakeover('tun', false))
onButton('toggle-sysproxy', () => toggleTakeover('systemProxy', false))
onButton('banner-enable-tun', () => toggleTakeover('tun', true))
onButton('banner-enable-sysproxy', () => toggleTakeover('systemProxy', true))

onButton('connect', async () => {
  const connect = !state.connected && !(state.wanted && state.autoReconnect)
  if (connect && state.settings.tunEnabled) await api('/api/elevate', {})
  await api(connect ? '/api/connect' : '/api/disconnect', {})
  await refresh()
  schedulePoll()
})
onButton('reconnect', async () => {
  if (state.settings.tunEnabled) await api('/api/elevate', {})
  await api('/api/reconnect', {})
  await refresh()
  tell('已重新连接')
})
$('active-select').onchange = e => {
  const select = e.currentTarget, id = select.value
  run(select, async () => { await api('/api/source/select', { id }); await refresh() })
}
onButton('copy-address', async () => {
  await navigator.clipboard.writeText($('endpoint').textContent)
  tell('已复制代理地址')
})
onButton('copy-shell', async () => {
  const cmd = proxyShellCommand(state?.settings, state?.traffic, shellFormat)
  if (!cmd) throw Error('尚未配置可用代理端口。')
  await navigator.clipboard.writeText(cmd)
  tell('已复制终端代理命令（' + (shellFormat === 'bash' ? 'Bash export' : 'CMD set') + '）')
})
for (const btn of document.querySelectorAll('.seg-btn[data-shell]')) {
  btn.addEventListener('click', () => {
    shellFormat = btn.dataset.shell
    document.querySelectorAll('.seg-btn[data-shell]').forEach(el => el.classList.toggle('is-active', el.dataset.shell === shellFormat))
    renderShellCommand()
  })
}

async function probe(id) {
  const result = await api('/api/source/probe', { id })
  if (!Number.isFinite(result.latencyMs) || result.latencyMs < 0) throw Error('未收到有效延迟样本。')
  latency.set(id, result.latencyMs)
  if (page === 'library') renderLibrary()
  renderTelemetry()
  tell((byId(id)?.name || '节点') + ' · ' + result.latencyMs + ' ms')
}
onButton('probe', async () => {
  if (!state.connected) return probe(state.selected)
  const value = await api('/api/engine/probe', {})
  if (Number.isFinite(value.latencyMS)) {
    lastLatencySampleAt = Date.now()
    telemetry.recordProbe(value.latencyMS)
    telemetryRev++
  }
  await refresh()
  if (value.latencyMS < 0) tell('当前连接测速超时')
  else if (Number.isFinite(value.latencyMS)) tell('当前连接延迟 ' + latencyText(value.latencyMS))
  else throw Error('当前连接尚未获得有效延迟样本。')
})

const typeNames = { url: 'URL 订阅', file: '文件', paste: '粘贴配置', node: '公司节点', cloud: '云端订阅', yaml: 'Clash YAML', conf: 'WireGuard', ygnode: 'YG 节点', builtin: '预置节点' }
function displayDate(value) {
  if (!value) return ''
  const date = new Date(typeof value === 'number' ? value * 1000 : value)
  return Number.isFinite(date.getTime()) ? date.toLocaleDateString('zh-CN') : ''
}
function usageText(source) {
  const u = source.usage || source
  const used = (u.upload ?? u.uploadBytes ?? 0) + (u.download ?? u.downloadBytes ?? 0)
  const total = u.total ?? u.totalBytes
  const expire = displayDate(u.expire ?? u.expireAt)
  return [used || total ? '已用 ' + bytes(used) + (total ? ' / ' + bytes(total) : '') : '', expire && '到期 ' + expire].filter(Boolean).join(' · ')
}
function download(name, content) {
  if (typeof content !== 'string' || !content) throw Error('导出的配置为空。')
  const url = URL.createObjectURL(new Blob([content], { type: 'application/octet-stream' }))
  const link = node('a')
  link.href = url
  link.download = (name || 'yg-profile.yaml').replace(/[\\/:*?"<>|\x00-\x1f]/g, '_')
  document.body.append(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
bindForm($('edit-form'), async () => {
  const f = $('edit-form'), id = f.dataset.id, name = f.elements.name.value.trim(), content = f.elements.content.value
  if (!name || !content.trim()) throw Error('请填写名称和配置内容。')
  await api('/api/source/replace', { id, name, content })
  $('edit-dialog').close()
  await refresh()
  tell('配置已更新')
})
$('edit-dialog').addEventListener('close', () => { editDialogSeq++; $('edit-form').reset(); delete $('edit-form').dataset.id })

const searchSources = $('find-source'), sortSources = $('sort-source')
const batchFilter = $('batch-filter'), groupFilter = $('group-filter')
function setFilterOptions(select, options) {
  const stamp = JSON.stringify(options)
  if (stamp === select.dataset.options) return
  const previous = select.value
  select.replaceChildren(...options.map(([value, label]) => new Option(label, value)))
  select.value = options.some(([v]) => v === previous) ? previous : ''
  select.dataset.options = stamp
}
function exportButton(source, label, asPackage) {
  return button(label, () => {
    const detail = source.readOnly ? '将导出当前账号分配给本机的连接凭据。'
      : asPackage && source.format === 'yaml' ? '仅适用于独立代理。保留策略组或动态节点时，请导出原始 YAML。' : ''
    action(label, '「' + source.name + '」' + detail + '导出文件含有凭据，请保存在可信的位置。', '确认导出', async () => {
      // Credentials are requested only after explicit confirmation; the server rechecks access.
      const file = await exportFile(api, source.id, asPackage)
      download(file.name, file.content)
    })
  })
}
onButton('drop-batch', () => {
  const id = batchFilter.value, batch = importBatches(state.sources).find(b => b.id === id)
  if (!batch) throw Error('请选择导入批次。')
  const current = active()?.batchID === id && state.connected
  action('清理导入批次', '将从本机删除「' + batch.name + '」中的全部 ' + batch.count + ' 个节点（含筛选条件外的节点）。' +
    (current ? '当前连接也会断开。' : ''), '删除整批节点', async () => {
    await api('/api/source/drop-group', { id })
    $('action-dialog').close()
    batchFilter.value = groupFilter.value = ''
    await refresh()
    if (!$('batch-tools').hidden) batchFilter.focus()
    else searchSources.focus()
    tell('已清理导入批次')
    return false
  })
})

function renderLibrary() {
  if (page !== 'library' || !state) return
  const query = searchSources.value.trim().toLocaleLowerCase()
  const batches = importBatches(state.sources)
  const names = new Set(), duplicates = new Set()
  for (const b of batches) {
    if (names.has(b.name)) duplicates.add(b.name)
    names.add(b.name)
  }
  setFilterOptions(batchFilter, [['', '全部批次'], ...batches.map(b => [b.id, b.name + (duplicates.has(b.name) ? ' · ' + b.id.slice(-6) : '') + '（' + b.count + '）'])])
  const batchID = batchFilter.value
  const available = state.sources.filter(s => !batchID || s.batchID === batchID)
  const groupNames = [...new Set(available.flatMap(s => s.groups || []))].sort((a, b) => a.localeCompare(b, 'zh-CN'))
  setFilterOptions(groupFilter, [['', '全部分组'], ...groupNames.map(g => [g, g])])
  $('batch-tools').hidden = !batches.length && !groupNames.length
  $('group-label').hidden = !groupNames.length
  $('drop-batch').hidden = !batchID
  const group = groupFilter.value
  const stamp = JSON.stringify([state.sources, state.selected, query, sortSources.value, batchID, group, [...latency]])
  if (sourceStamp === stamp) return
  sourceStamp = stamp
  const list = available.filter(s => (!group || s.groups?.includes(group)) &&
    [s.name, s.kind, typeNames[s.kind], s.format, s.regionCode, s.batchName, ...(s.groups || [])].join(' ').toLocaleLowerCase().includes(query))
  if (sortSources.value === 'name') list.sort((a, b) => a.name.localeCompare(b.name, 'zh-CN'))
  if (sortSources.value === 'latency') {
    const delay = s => {
      const ms = latency.get(s.id) ?? s.latencyMs
      return Number.isFinite(ms) && ms >= 0 ? ms : Infinity
    }
    list.sort((a, b) => delay(a) - delay(b))
  }
  setText($('source-count'), query || batchID || group ? '找到 ' + list.length + ' 个来源，共 ' + state.sources.length + ' 个' : state.sources.length + ' 个来源')
  const rows = list.map(s => {
    const current = state.selected === s.id
    const row = node('article', undefined, 'source' + (current ? ' current' : ''))
    const info = node('div')
    info.append(node('h3', s.name || s.id))
    const ms = latency.get(s.id) ?? s.latencyMs
    info.append(node('p', [current && '当前线路', s.readOnly && '只读', typeNames[s.kind] || s.kind,
      s.regionCode, s.format && s.format !== s.kind && s.format, Number.isFinite(ms) && latencyText(ms),
      s.remote && 'URL 订阅', s.status === 'maintenance' && '维护中', s.updatedAt && '更新于 ' + displayDate(s.updatedAt)].filter(Boolean).join(' · ')))
    if (s.batchID || s.groups?.length) info.append(node('p', [s.batchID && '批次 ' + (s.batchName || '未命名'), s.groups?.length && '分组 ' + s.groups.join('、')].filter(Boolean).join(' · ')))
    const usage = usageText(s)
    if (usage) info.append(node('p', usage))
    const tools = node('div', undefined, 'actions')
    if (s.readOnly) {
      const link = node('a', s.kind === 'node' ? '账号详情' : '订阅管理')
      link.href = s.kind === 'node' ? '#account' : '#subscriptions'
      tools.append(link)
      if (s.kind === 'node' && s.id.startsWith('node:')) tools.append(exportButton(s, '导出账号节点包', true))
    }
    if (!current) tools.append(button('选用', async () => { await api('/api/source/select', { id: s.id }); await refresh() }))
    tools.append(button('测速', () => probe(s.id)))
    if (!s.readOnly) {
      if (s.remote) {
        const via = node('input')
        via.type = 'checkbox'
        via.checked = !!s.viaProxy
        const label = node('label')
        label.append(via, '通过代理刷新')
        tools.append(label, button('刷新', async () => {
          await api('/api/source/refresh', { id: s.id, viaProxy: via.checked }); await refresh(); tell('订阅已刷新')
        }))
      }
      tools.append(button('编辑配置', async () => {
        const view = navigation, req = ++editDialogSeq
        const out = await api('/api/source/export', { id: s.id })
        if (navigation !== view || req !== editDialogSeq || quit) return
        const form = $('edit-form')
        form.dataset.id = s.id
        form.elements.name.value = out.name || s.name
        form.elements.content.value = out.content
        $('edit-dialog').showModal()
      }))
      tools.append(button('重命名', () => action('重命名来源', s.name, '保存', async name => {
        if (!name) throw Error('请填写名称。')
        await api('/api/source/rename', { id: s.id, name }); await refresh()
      }, s.name)))
      if (s.format === 'yaml') tools.append(exportButton(s, '导出原始 YAML', false))
      tools.append(exportButton(s, s.format === 'yaml' ? '导出单节点包' : '导出节点包', true))
      tools.append(button('删除', () => action('删除来源', '确认从本机移除「' + s.name + '」？', '删除', async () => {
        await api('/api/source/delete', { id: s.id }); await refresh()
      }), 'danger'))
    }
    row.append(info, tools)
    return row
  })
  $('sources').replaceChildren(...(rows.length ? rows : [node('p', query || batchID || group ? '没有匹配的节点。' : '暂无节点。可导入本地配置、订阅 URL，或在账号页同步节点。', 'empty')]))
}
const debouncedRenderLibrary = debounce(renderLibrary, 120)
searchSources.oninput = debouncedRenderLibrary
sortSources.onchange = batchFilter.onchange = groupFilter.onchange = renderLibrary

function importMethod() {
  const f = importer.elements, method = f.method.value
  if (method === 'url') f.layout.value = 'source'
  const layout = f.layout.value
  $('import-mode-label').hidden = method === 'url'
  f.layout.disabled = method === 'url'
  $('import-name-label').hidden = layout === 'rules'
  $('import-name-title').textContent = layout === 'bulk' ? '批次名称（可选）' : '名称（可选）'
  $('import-with-rules').hidden = layout !== 'bulk'
  f.importRules.disabled = layout !== 'bulk'
  $('import-title').textContent = layout === 'rules' ? '导入分流规则' : layout === 'bulk' ? '批量导入节点' : '导入节点或订阅'
  $('import-submit').textContent = layout === 'rules' ? '预览规则' : layout === 'bulk' ? '拆分并导入' : '导入'
  $('import-hint').textContent = layout === 'rules' ? '先预览可离线使用的规则，点击“应用策略”后生效。'
    : layout === 'bulk' ? '每个独立代理保存为一个本地节点，可分别选用、改名或导出。' : ''
  f.file.accept = layout === 'source' ? '.conf,.ygnode,.yaml,.yml,.txt,.json' : '.yaml,.yml,.json'
  importer.querySelectorAll('[data-method]').forEach(label => {
    const visible = label.dataset.method === method
    label.hidden = !visible
    const input = label.querySelector('input,textarea')
    input.disabled = !visible
    input.required = visible && input.type !== 'checkbox'
  })
}
importer.elements.method.onchange = importMethod
importer.elements.layout.onchange = importMethod
function openImporter(layout) {
  importer.reset()
  importer.elements.layout.value = layout
  importMethod()
  $('import-dialog').showModal()
}
onButton('import-open', () => openImporter('source'))
onButton('import-policy', () => openImporter('rules'))
$('import-dialog').addEventListener('close', () => { importer.reset() })
async function readFile(file) {
  if (!file || !file.size) throw Error('请选择非空配置文件。')
  if (file.size > 16 * 1024 * 1024) throw Error('文件超过 16 MiB。')
  return file.text()
}
bindForm(importer, async () => {
  const f = importer.elements
  const layout = f.layout.value, importRules = layout === 'bulk' && f.importRules.checked
  const payload = { name: layout === 'rules' ? '' : f.name.value.trim() }
  if (f.method.value === 'url') {
    const url = new URL(f.url.value)
    if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password) throw Error('请输入 HTTP 或 HTTPS 订阅地址。')
    payload.url = url.href; payload.viaProxy = f.viaProxy.checked
  } else if (f.method.value === 'file') {
    const file = f.file.files[0]
    payload.content = await readFile(file)
    payload.name ||= file.name
  } else {
    payload.content = f.content.value
    if (!payload.content.trim()) throw Error('请粘贴配置内容。')
  }
  const result = await importContent(api, layout, payload, importRules)
  const skipped = result.skippedRuleSets ? '，已跳过 ' + result.skippedRuleSets + ' 条外部规则集引用' : ''
  if (layout === 'rules') {
    if (!Array.isArray(result.rules) || !result.rules.length) throw Error('文件中没有可预览的离线规则。')
    dirty.add(policy)
    policy.elements.ruleSource.value = 'clashSnapshot'
    policy.elements.snapshot.value = result.rules.join('\n')
    $('snapshot-summary').textContent = '预览 ' + result.rules.length + ' 条离线规则' + skipped + '。点击“应用策略”保存。'
    fillSettings(true)
    $('import-dialog').close()
    if (location.hash !== '#policies') location.hash = 'policies'
    policy.elements.snapshot.focus()
    return
  }
  $('import-dialog').close()
  await refresh()
  if (layout === 'bulk' && importRules) {
    policy.elements.ruleSource.value = state.settings.ruleSource
    policy.elements.snapshot.value = (state.settings.policyRules || []).join('\n')
    $('snapshot-summary').textContent = ''
    fillSettings(true)
  }
  tell(layout === 'bulk' ? '已导入 ' + result.count + ' 个独立节点' + skipped : '已导入配置')
})

function fillSettings(force = false) {
  if (!state) return
  const s = state.settings
  if (!dirty.has(network) && (force || !network.contains(document.activeElement))) {
    delete network.dataset.modeEdit
    for (const k of ['proxyEnabled', 'systemProxyEnabled', 'tunEnabled']) network.elements[k].checked = !!s[k]
    for (const k of ['mixedPort', 'socksPort', 'httpPort']) network.elements[k].value = s[k] || ''
  }
  if (!dirty.has(policy) && (force || !policy.contains(document.activeElement))) {
    for (const k of ['mode', 'ruleSource', 'fallback']) policy.elements[k].value = k === 'mode' && s[k] === 'global' ? 'all' : s[k]
    policy.elements.aiAppsViaVPN.checked = !!s.aiAppsViaVPN
    policy.elements.snapshot.value = (s.policyRules || []).join('\n')
    $('snapshot-summary').textContent = ''
  }
  $('snapshot-fields').hidden = policy.elements.ruleSource.value !== 'clashSnapshot'
  const selected = active()
  const yaml = selected?.format === 'yaml'
  setText($('policy-hint'), policy.elements.mode.value !== 'rule' ? '全局模式下，连接使用所选的全局策略。'
    : yaml ? '当前 YAML 订阅使用订阅内的规则，自定义规则优先匹配。'
    : '独立节点使用所选规则来源。AI 优先覆盖 Gemini、Antigravity 和 ChatGPT。')
}
for (const form of [network, policy]) {
  form.oninput = e => {
    if (form === network && ['tunEnabled', 'systemProxyEnabled'].includes(e.target.name)) network.dataset.modeEdit = e.target.name
    if (form === network && e.target.checked) {
      if (e.target === network.elements.tunEnabled) network.elements.systemProxyEnabled.checked = false
      if (e.target === network.elements.systemProxyEnabled) network.elements.tunEnabled.checked = false
    }
    dirty.add(form)
    if (e.target === policy.elements.snapshot) $('snapshot-summary').textContent = ''
    fillSettings()
  }
  form.onreset = e => { e.preventDefault(); dirty.delete(form); fillSettings(true) }
}
function syncForms(fromPoll = false) {
  if (!state) return
  const nextSettingsStamp = JSON.stringify([state.settings, active()?.format || ''])
  if (!fromPoll || settingsStamp !== nextSettingsStamp) {
    settingsStamp = nextSettingsStamp
    fillSettings(!fromPoll)
  }
  const nextPrefsStamp = JSON.stringify([
    state.autoSyncOnLaunch, state.connectOnLaunch, state.autoReconnect, state.trayLatency, state.autostart
  ])
  if (!fromPoll || prefsStamp !== nextPrefsStamp) {
    prefsStamp = nextPrefsStamp
    for (const box of document.querySelectorAll('[data-preference]')) {
      const value = state[box.dataset.preference]
      box.parentElement.hidden = typeof value !== 'boolean'
      if (!box.dataset.pending) box.checked = !!value
    }
    if (!$('auto-sync').dataset.pending) { $('auto-sync').checked = !!state.autoSyncOnLaunch; $('auto-sync').disabled = false }
    if (!$('autostart').dataset.pending) $('autostart').checked = !!state.autostart
  }
  for (const element of [network, policy]) {
    const submitBtn = element.querySelector('button[type=submit]')
    submitBtn.disabled = quit || !state || !!submitBtn.dataset.pending
  }
}
async function submitSettings(form, patch) {
  await saveSettings(patch)
  dirty.delete(form); fillSettings(true); tell('已应用设置')
}
bindForm(network, async () => {
  const patch = networkOptions(network.elements)
  // A stale port form must never authorize a takeover.
  if (network.dataset.modeEdit !== 'systemProxyEnabled') delete patch.systemProxyEnabled
  if (network.dataset.modeEdit !== 'tunEnabled') delete patch.tunEnabled
  if (patch.tunEnabled && !state.settings.tunEnabled) await api('/api/elevate', {})
  await submitSettings(network, patch)
})
bindForm(policy, () => {
  const f = policy.elements
  const patch = { mode: f.mode.value, ruleSource: f.ruleSource.value, fallback: f.fallback.value, aiAppsViaVPN: f.aiAppsViaVPN.checked }
  if (patch.ruleSource === 'clashSnapshot') patch.policyRules = snapshotRules(f.snapshot.value)
  return submitSettings(policy, patch)
})

function ruleEditor(index) {
  const rules = state.settings.rules || []
  ruleEdit = { index, original: JSON.stringify(rules) }
  const rule = rules[index] || { kind: 'suffix', value: '', action: 'proxy' }
  $('rule-title').textContent = index < 0 ? '添加规则' : '编辑规则'
  for (const key of ['kind', 'value', 'action']) ruleForm.elements[key].value = rule[key]
  $('rule-dialog').showModal()
  ruleForm.elements.value.focus()
}
function currentRules(original) {
  const rules = state.settings.rules || []
  if (JSON.stringify(rules) !== original) throw Error('规则列表已有更改，请重新选择。')
  return [...rules]
}
bindForm(ruleForm, async () => {
  const f = ruleForm.elements
  const entry = { kind: f.kind.value, value: f.value.value.trim(), action: f.action.value }
  if (entry.kind === 'suffix') {
    entry.value = entry.value.toLowerCase().replace(/^\.+|\.+$/g, '')
    if (!entry.value || entry.value.length > 253 || !entry.value.split('.').every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part))) {
      throw Error('请填写有效的域名后缀，例如 example.com。')
    }
  } else {
    const match = /^([^/]+)\/(0|[1-9]\d{0,2})$/.exec(entry.value)
    const host = match?.[1] || '', ipv6 = host.includes(':')
    let valid = false
    if (ipv6 && /^[a-fA-F0-9:.]+$/.test(host)) {
      try { valid = Boolean(new URL('http://[' + host + ']').hostname) } catch {}
    } else if (!ipv6) {
      const octets = host.split('.')
      valid = octets.length === 4 && octets.every(n => /^(0|[1-9]\d{0,2})$/.test(n) && Number(n) <= 255)
    }
    if (!match || !valid || Number(match[2]) > (ipv6 ? 128 : 32)) throw Error('请填写完整 IPv4 或 IPv6 网段，例如 10.0.0.0/8。')
  }
  const rules = currentRules(ruleEdit.original)
  if (ruleEdit.index < 0) rules.push(entry)
  else rules[ruleEdit.index] = entry
  await saveSettings({ rules })
  $('rule-dialog').close(); tell('规则已保存')
})
onButton('add-rule', () => ruleEditor(-1))

function renderRules() {
  if (page !== 'policies' || !state) return
  const rules = state.settings.rules || [], original = JSON.stringify(rules)
  const query = $('find-rule').value.trim().toLocaleLowerCase()
  const nextStamp = JSON.stringify([original, query])
  if (ruleStamp === nextStamp) return
  ruleStamp = nextStamp
  const rows = []
  rules.forEach((rule, i) => {
    const label = [kinds[rule.kind] || rule.kind, rule.value, actions[rule.action] || rule.action]
    if (!label.join(' ').toLocaleLowerCase().includes(query)) return
    const row = node('li')
    const desc = node('div', undefined, 'rule-content')
    desc.append(node('small', (i + 1) + ' · ' + label[0] + ' · ' + label[2]), node('code', label[1]))
    const tools = node('div', undefined, 'actions')
    for (const [delta, title] of [[-1, '上移'], [1, '下移']]) {
      if (rules[i + delta]) tools.append(button(title, async () => {
        const next = currentRules(original)
        ;[next[i], next[i + delta]] = [next[i + delta], next[i]]
        await saveSettings({ rules: next })
      }))
    }
    tools.append(button('编辑', () => ruleEditor(i)), button('删除', () => action('删除规则', rule.value, '删除', async () => {
      const next = currentRules(original)
      next.splice(i, 1); await saveSettings({ rules: next })
    }), 'danger'))
    row.append(desc, tools); rows.push(row)
  })
  $('rules').replaceChildren(...(rows.length ? rows : [node('li', query ? '没有匹配的规则。' : '尚未添加自定义规则。', 'empty')]))
}
$('find-rule').oninput = debounce(renderRules, 120)

function bindPreference(box, key) {
  box.onchange = () => {
    const checked = box.checked
    run(box, async () => {
      try { await api('/api/preferences', { [key]: checked }); await refresh() }
      finally { box.checked = !!state?.[key] }
    })
  }
}
bindPreference($('auto-sync'), 'autoSyncOnLaunch')
for (const box of document.querySelectorAll('[data-preference]')) bindPreference(box, box.dataset.preference)
$('autostart').onchange = e => {
  const box = e.currentTarget, enabled = box.checked
  run(box, async () => {
    try { await api('/api/autostart', { enabled }); await refresh() }
    finally { box.checked = !!state?.autostart }
  })
}
onButton('elevate', async () => { await api('/api/elevate', {}); tell('TUN 后台服务已启动') })
function stopped(message) {
  quit = true
  clearTimeout(pollTimer)
  for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close()
  renderTelemetry()
  for (const link of document.querySelectorAll('nav a')) {
    link.setAttribute('aria-disabled', 'true')
    link.tabIndex = -1
  }
  for (const control of document.querySelectorAll('main button,main input,main select,main textarea')) control.disabled = true
  $('error').textContent = message
  $('error').hidden = false
}
onButton('quit', () => action('退出意构加速', '这会断开当前连接并关闭托盘程序。', '退出', async () => {
  await api('/api/quit', {}); stopped('意构加速已退出。可以关闭此窗口。')
}))

function displayUpdate(update, force = false) {
  const stamp = JSON.stringify([update.available, update.forceUpdate, update.version, update.notes])
  if (!force && updateStamp === stamp) return
  updateStamp = stamp
  const required = update.available === true && update.forceUpdate === true
  $('required-update').hidden = !required
  if (required) $('required-version').textContent = '需要更新至 v' + update.version
  $('update-note').textContent = update.available ? (required ? '需要更新至 v' : '可更新至 v') + update.version + (update.notes ? '\n' + update.notes : '') : '当前已是最新版本'
  $('update-install').hidden = !update.available
}
onButton('update-check', async () => {
  $('update-note').textContent = '正在检查 Windows 版本…'
  try {
    displayUpdate(await api('/api/update/check', {}), true)
  } catch (err) { $('update-note').textContent = '检查失败'; throw err }
})
function confirmInstall() {
  action('安装更新', '下载并校验安装包后，意构加速将退出并打开安装程序。', '下载并安装', async () => {
    $('update-note').textContent = '正在下载并校验安装包…'
    try {
      await api('/api/update/install', {})
      $('required-update').hidden = true
      stopped('安装程序已启动。请完成安装后重新打开意构加速。')
    } catch (err) { $('update-note').textContent = '安装失败，可重新检查更新'; throw err }
  })
}
onButton('required-install', confirmInstall)
onButton('update-install', confirmInstall)

// Appearance (merged into #settings) with macOS v1.0.12 6-accent palette
const appearance = { mode: 'system', color: 'blue', ink: 'accent' }
const themeChoices = { mode: ['system', 'light', 'dark'], color: Object.keys(colors), ink: ['accent', 'label'] }
const swatchColors = {
  blue: 'light-dark(#0A66E6, #3B93FF)',
  teal: 'light-dark(#0F756E, #2ED4BF)',
  indigo: 'light-dark(#4F45E6, #828CF7)',
  amber: 'light-dark(#C2570A, #FA913D)',
  rose: 'light-dark(#BF123D, #FA7085)',
  graphite: 'light-dark(#26262B, #E3E3E8)'
}

function applyTheme() {
  for (const [key, value] of Object.entries(appearance)) document.documentElement.dataset[key] = value
  $('appearance-mode').value = appearance.mode
  $('ink').value = appearance.ink
  $('swatches').querySelectorAll('input').forEach(input => { input.checked = input.value === appearance.color })
  scheduleChartsDraw(true)
}
function setTheme(key, value) {
  if (!themeChoices[key].includes(value)) return
  appearance[key] = value
  applyTheme()
  // The app listens on a fresh loopback port after each restart. A host-only
  // cookie preserves these three non-secret display choices across ports.
  const encoded = encodeURIComponent(JSON.stringify(appearance))
  document.cookie = 'yg-vpn-appearance=' + encoded + '; Path=/; SameSite=Strict; Max-Age=31536000'
}
try {
  const cookie = document.cookie.split('; ').find(part => part.startsWith('yg-vpn-appearance='))
  const saved = cookie ? JSON.parse(decodeURIComponent(cookie.slice('yg-vpn-appearance='.length))) : {}
  for (const key of Object.keys(appearance)) if (themeChoices[key].includes(saved[key])) appearance[key] = saved[key]
} catch {}

Object.entries(colors).forEach(([value, title]) => {
  const label = node('label', undefined, 'swatch-pill')
  const input = node('input')
  const dot = node('span', undefined, 'swatch-dot')
  dot.setAttribute('aria-hidden', 'true')
  input.type = 'radio'; input.name = 'accent'; input.value = value
  input.onchange = () => setTheme('color', value)
  label.style.setProperty('--swatch', swatchColors[value] || '#0A66E6')
  label.append(input, dot, node('span', title))
  $('swatches').append(label)
})
$('appearance-mode').onchange = e => setTheme('mode', e.target.value)
$('ink').onchange = e => setTheme('ink', e.target.value)
applyTheme()

if (typeof window.matchMedia === 'function') {
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => scheduleChartsDraw(true))
}
if (typeof ResizeObserver === 'function') {
  const ro = new ResizeObserver(() => scheduleChartsDraw(true))
  for (const wrap of document.querySelectorAll('#overview .chart-wrap')) ro.observe(wrap)
}
window.addEventListener('resize', () => scheduleChartsDraw(true))

async function navigate(moveFocus) {
  if (quit) return
  const { page: resolved, target } = resolveRoute(location.hash)
  if (resolved === 'main') { $('main').focus(); return }
  function focusCard() {
    if (resolved === 'settings' && target === 'appearance') {
      const card = $('appearance-card')
      if (!card) return false
      card.focus({ preventScroll: true })
      card.scrollIntoView({ block: 'start' })
      return true
    }
    const card = resolved === 'engine' && target && $('engine-' + target)
    if (!card) return false
    card.tabIndex = -1
    card.focus({ preventScroll: true })
    card.scrollIntoView({ block: 'start' })
    return true
  }
  if (page === 'engine' && resolved === 'engine' && typeof moduleCleanup === 'function' && focusCard()) return
  if (page === 'settings' && resolved === 'settings' && target === 'appearance' && focusCard()) return
  const seq = ++navigation
  if (typeof moduleCleanup === 'function') moduleCleanup()
  moduleCleanup = undefined
  page = resolved
  const mod = ['account', 'subscriptions', 'engine'].includes(page)
  for (const section of document.querySelectorAll('main > section')) section.hidden = section.id !== (mod ? 'module-view' : page)
  $('error').hidden = true
  document.querySelectorAll('nav a').forEach(a => {
    if (a.hash === '#' + page) a.setAttribute('aria-current', 'page')
    else a.removeAttribute('aria-current')
  })
  $('page-title').textContent = pageTitles[page]
  document.title = '意构加速 · ' + pageTitles[page]
  if (moveFocus) $('main').focus({ preventScroll: true })
  $('sync-card').hidden = page !== 'account'
  const host = $('module-body')
  host.replaceChildren()
  if (!mod) {
    if (page === 'overview') { renderTelemetry(); scheduleChartsDraw(true) }
    if (page === 'library') renderLibrary()
    if (page === 'policies') renderRules()
    if (page === 'settings' && target === 'appearance') focusCard()
    schedulePoll()
    return
  }
  const root = node('div')
  root.textContent = '正在读取…'
  host.append(root)
  try {
    const module = page === 'engine' ? await import('/engine.js') : await import('/account.js')
    if (seq !== navigation) return
    const mount = { account: module.mountAccount, subscriptions: module.mountSubscriptions, engine: module.mountEngine }[page]
    root.replaceChildren()
    const cleanup = await mount(root, api, refresh)
    if (seq === navigation) {
      moduleCleanup = cleanup
      focusCard()
    } else if (typeof cleanup === 'function') cleanup()
  } catch (err) {
    if (seq !== navigation) return
    root.replaceChildren(button('重新加载', () => navigate(false)))
    showError(err)
  }
  schedulePoll()
}
window.addEventListener('hashchange', () => navigate(true))

let polling = false
function pollInterval() {
  return page === 'overview' && state?.connected ? 1500 : 4000
}
function schedulePoll() {
  clearTimeout(pollTimer)
  if (quit || document.hidden) return
  pollTimer = setTimeout(poll, pollInterval())
}
async function poll() {
  clearTimeout(pollTimer)
  if (document.hidden || polling || quit) return
  polling = true
  try {
    await refresh({ fromPoll: true })
  } catch (err) {
    if ($('error').hidden || $('error').dataset.source === 'poll') {
      $('error').dataset.source = 'poll'
      $('error').textContent = errorMessage(err)
      $('error').hidden = false
    }
  } finally {
    polling = false
    schedulePoll()
  }
}

// Lightweight local 1s uptime tick without network requests
setInterval(() => {
  if (quit || document.hidden || page !== 'overview' || !state?.connected) return
  setText($('uptime'), formatUptime(state.traffic?.startedAt, true))
}, 1000)

for (const section of [$('overview'), $('library'), $('settings'), $('policies')]) section.inert = true
poll()
window.addEventListener('pageshow', poll)
document.addEventListener('visibilitychange', () => {
  if (document.hidden) clearTimeout(pollTimer)
  else poll()
})
navigate(false)
