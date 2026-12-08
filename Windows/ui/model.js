export const modes = { rule: '按规则分流', all: '全局代理', direct: '全局直连' }
export const origins = { builtin: '内置自动分流', clashSnapshot: 'Clash 规则快照', custom: '自定义规则' }
export const actions = { proxy: '代理', direct: '直连' }
export const kinds = { suffix: '域名后缀', cidr: 'IP 网段' }
export const colors = { blue: '海湾蓝', teal: '青瓷绿', indigo: '靛蓝紫', amber: '琥珀橙', rose: '绯霞红', graphite: '石墨灰' }
export const DEFAULT_MIXED_PORT = 7897

const validPages = new Set(['overview', 'library', 'subscriptions', 'policies', 'engine', 'account', 'settings'])

export function resolveRoute(rawHash) {
  const hash = String(rawHash || '').replace(/^#/, '')
  if (hash === 'main') return { page: 'main', target: '' }
  if (hash === 'appearance') return { page: 'settings', target: 'appearance' }
  const engineTarget = /^engine\/(groups|rules|diagnostics)$/.exec(hash)?.[1]
  if (engineTarget) return { page: 'engine', target: engineTarget }
  return { page: validPages.has(hash) ? hash : 'overview', target: '' }
}

export function bytes(n) {
  if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) return '—'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  const i = Math.min(units.length - 1, n > 0 ? Math.max(0, Math.floor(Math.log2(n) / 10)) : 0)
  return (n / (1024 ** i)).toLocaleString('zh-CN', { maximumFractionDigits: i ? 1 : 0 }) + ' ' + units[i]
}

export function rateText(n, connected = true) {
  if (!connected || typeof n !== 'number' || !Number.isFinite(n) || n < 0) return '—'
  return bytes(n) + '/s'
}

export function networkOptions(form) {
  const result = {}
  for (const name of ['proxyEnabled', 'systemProxyEnabled', 'tunEnabled']) result[name] = form[name].checked
  const ports = []
  for (const name of ['mixedPort', 'httpPort', 'socksPort']) {
    const raw = form[name].value.trim()
    if (raw && (!/^\d+$/.test(raw) || Number(raw) < 1 || Number(raw) > 65535)) throw Error('端口须在 1 至 65535 之间，留空可关闭。')
    result[name] = Number(raw)
    if (raw) ports.push(Number(raw))
  }
  if (new Set(ports).size !== ports.length) throw Error('请为不同协议使用不同端口。')
  if (!result.tunEnabled && !result.proxyEnabled) throw Error('请开启本地代理或 TUN 模式。')
  if (result.proxyEnabled && !ports.length) throw Error('请至少填写一个本地代理端口。')
  if (result.systemProxyEnabled && (!result.proxyEnabled || !(result.mixedPort || result.httpPort))) throw Error('Windows 系统代理需要启用本地代理并填写 HTTP 或混合端口。')
  return result
}

export function needsTakeoverWarning(state) {
  if (!state?.connected) return false
  const traffic = state.traffic
  const settings = state.settings
  const tun = typeof traffic?.tun === 'boolean' ? traffic.tun : Boolean(settings?.tunEnabled)
  const sys = typeof traffic?.systemProxy === 'boolean' ? traffic.systemProxy : Boolean(settings?.systemProxyEnabled)
  return !tun && !sys
}

function pickFallbackPort(usedPorts, preferred = DEFAULT_MIXED_PORT) {
  const used = new Set(usedPorts.filter(p => Number.isInteger(p) && p > 0))
  let candidate = preferred
  while (used.has(candidate) && candidate < 65535) candidate++
  return candidate
}

export function buildTakeoverPatch(settings, kind, enable) {
  const s = settings || {}
  const mixed = Number(s.mixedPort) || 0
  const http = Number(s.httpPort) || 0
  const socks = Number(s.socksPort) || 0
  if (kind === 'tun') {
    const patch = { tunEnabled: Boolean(enable) }
    if (!patch.tunEnabled && !s.proxyEnabled) {
      patch.proxyEnabled = true
      if (!mixed && !http && !socks) patch.mixedPort = pickFallbackPort([http, socks])
    }
    return patch
  }
  if (kind === 'systemProxy') {
    const patch = { systemProxyEnabled: Boolean(enable) }
    if (patch.systemProxyEnabled) {
      if (!s.proxyEnabled) patch.proxyEnabled = true
      if (!mixed && !http) patch.mixedPort = pickFallbackPort([socks])
    }
    return patch
  }
  throw Error('未知接管模式。')
}

export function proxyShellCommand(settings, traffic, shell = 'cmd') {
  const s = settings || {}
  const t = traffic || {}
  const httpPort = (t.running && (t.mixedPort || t.httpPort)) || (s.proxyEnabled && (s.mixedPort || s.httpPort)) || 0
  const socksPort = (t.running && (t.mixedPort || t.socksPort)) || (s.proxyEnabled && (s.mixedPort || s.socksPort)) || httpPort
  if (!httpPort && !socksPort) return ''
  const httpUrl = httpPort ? `http://127.0.0.1:${httpPort}` : ''
  const socksUrl = socksPort ? `socks5://127.0.0.1:${socksPort}` : ''
  if (shell === 'bash') {
    return [
      httpUrl && `https_proxy=${httpUrl}`,
      httpUrl && `http_proxy=${httpUrl}`,
      socksUrl && `all_proxy=${socksUrl}`
    ].filter(Boolean).reduce((acc, part) => acc ? `${acc} ${part}` : `export ${part}`, '')
  }
  if (shell === 'powershell') {
    return [
      httpUrl && `$env:HTTP_PROXY="${httpUrl}"`,
      httpUrl && `$env:HTTPS_PROXY="${httpUrl}"`,
      socksUrl && `$env:ALL_PROXY="${socksUrl}"`
    ].filter(Boolean).join('; ')
  }
  return [
    httpUrl && `set http_proxy=${httpUrl}`,
    httpUrl && `set https_proxy=${httpUrl}`,
    socksUrl && `set all_proxy=${socksUrl}`
  ].filter(Boolean).join(' && ')
}

export function latencyText(ms) {
  if (!Number.isFinite(ms)) return '—'
  return ms < 0 ? '超时' : ms + ' ms'
}

export function latencyLevel(ms) {
  if (!Number.isFinite(ms)) return 'none'
  if (ms < 0) return 'timeout'
  if (ms <= 1000) return 'fast'
  if (ms <= 2000) return 'moderate'
  return 'slow'
}

export function createTelemetryBuffer({ maxThroughput = 60, maxLatency = 46 } = {}) {
  let sessionStamp = ''
  let wasConnected = false
  let downHistory = []
  let upHistory = []
  let latencySamples = []

  function reset() {
    downHistory = []
    upHistory = []
    latencySamples = []
  }

  function pushLatency(ms) {
    if (!Number.isFinite(ms)) return
    const value = ms < 0 ? null : Math.round(ms)
    latencySamples.push(value)
    if (latencySamples.length > maxLatency) latencySamples.splice(0, latencySamples.length - maxLatency)
  }

  function pushSample({ connected = false, rxRate = 0, txRate = 0, latencyMS, startedAt = '', recordLatency = true } = {}) {
    const stamp = startedAt ? String(startedAt) : ''
    if (!connected) {
      if (wasConnected) {
        wasConnected = false
        sessionStamp = ''
        reset()
      }
      return
    }
    if (!wasConnected || (stamp && sessionStamp && stamp !== sessionStamp)) {
      reset()
    }
    wasConnected = true
    if (stamp) sessionStamp = stamp

    const down = Number.isFinite(rxRate) && rxRate > 0 ? rxRate : 0
    const up = Number.isFinite(txRate) && txRate > 0 ? txRate : 0
    downHistory.push(down)
    upHistory.push(up)
    if (downHistory.length > maxThroughput) downHistory.splice(0, downHistory.length - maxThroughput)
    if (upHistory.length > maxThroughput) upHistory.splice(0, upHistory.length - maxThroughput)

    if (recordLatency && Number.isFinite(latencyMS) && latencyMS !== 0) {
      pushLatency(latencyMS)
    }
  }

  function recordProbe(ms) {
    if (!Number.isFinite(ms)) return
    pushLatency(ms)
  }

  function summary() {
    let peakRate = 0
    for (const v of downHistory) if (v > peakRate) peakRate = v
    for (const v of upHistory) if (v > peakRate) peakRate = v
    let sum = 0, valid = 0, min = Infinity, max = -Infinity, timeouts = 0
    for (const v of latencySamples) {
      if (v === null) {
        timeouts++
      } else {
        sum += v
        valid++
        if (v < min) min = v
        if (v > max) max = v
      }
    }
    const latest = latencySamples.length ? latencySamples[latencySamples.length - 1] : undefined
    return {
      peakRate,
      avgLatency: valid ? Math.round(sum / valid) : null,
      minLatency: valid ? min : null,
      maxLatency: valid ? max : null,
      timeouts,
      latestLatency: latest === null ? -1 : latest
    }
  }

  return {
    pushSample,
    recordProbe,
    reset,
    summary,
    get downHistory() { return downHistory },
    get upHistory() { return upHistory },
    get latencySamples() { return latencySamples }
  }
}

export function debounce(fn, wait = 120) {
  let timer = null
  function wrapped(...args) {
    clearTimeout(timer)
    timer = setTimeout(() => {
      timer = null
      fn.apply(this, args)
    }, wait)
  }
  wrapped.cancel = () => {
    clearTimeout(timer)
    timer = null
  }
  return wrapped
}

// The textarea contains editable, normalized rules. YAML is decoded by /api/policy/import.
export function snapshotRules(text) {
  const rows = text.split(/\r?\n/).map(line => line.trim()).filter(Boolean)
  if (!rows.length) throw Error('规则清单为空。')
  if (rows.some(line => !/^[a-z][a-z\d-]*,.+/i.test(line))) throw Error('每行须为一条规则，例如 MATCH,DIRECT。')
  return rows
}

export async function importContent(api, layout, payload, importRules) {
  if (layout === 'rules') return api('/api/policy/import', { content: payload.content })
  if (layout === 'bulk') return api('/api/source/bulk', { name: payload.name, content: payload.content, importRules })
  return api('/api/source/import', payload)
}

export async function exportFile(api, id, asPackage) {
  const file = await api(asPackage ? '/api/source/package' : '/api/source/export', { id })
  const format = asPackage ? 'ygnode' : file.format
  if (!['yaml', 'conf', 'ygnode'].includes(format) || (asPackage && file.format !== format)) throw Error('导出格式无效。')
  const stem = (file.name || 'yg-profile').replace(/\.(?:ya?ml|conf|ygnode)$/i, '')
  return { name: (stem || 'yg-profile') + '.' + format, content: file.content }
}

export function importBatches(sources) {
  const batches = new Map()
  for (const s of sources) {
    if (!s.batchID || s.readOnly) continue
    let batch = batches.get(s.batchID)
    if (!batch) {
      batch = { id: s.batchID, name: s.batchName || '未命名批次', count: 0 }
      batches.set(s.batchID, batch)
    }
    batch.count++
  }
  return [...batches.values()].reverse()
}
