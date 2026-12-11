import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'

// Load the shipped browser modules without requiring an npm manifest or a server.
async function loadModule(name) {
  const data = await readFile(new URL('../' + name, import.meta.url))
  return import('data:text/javascript;base64,' + data.toString('base64'))
}
const { api } = await loadModule('api.js')
const {
  DEFAULT_MIXED_PORT, bytes, rateText, networkOptions, snapshotRules,
  importContent, exportFile, latencyText, latencyLevel, importBatches,
  resolveRoute, needsTakeoverWarning, buildTakeoverPatch, proxyShellCommand,
  createTelemetryBuffer, debounce
} = await loadModule('model.js')

test('local API sends current session to the local API only', async t => {
  const origin = 'http://127.0.0.1:18080'
  let token = 'session-one'
  const calls = []
  const originalLocation = Object.getOwnPropertyDescriptor(globalThis, 'location')
  const originalSession = Object.getOwnPropertyDescriptor(globalThis, 'sessionStorage')
  Object.defineProperty(globalThis, 'location', { configurable: true, value: { origin } })
  Object.defineProperty(globalThis, 'sessionStorage', { configurable: true, value: { getItem: key => key === 'yg-session' ? token : null } })
  t.after(() => {
    if (originalLocation) Object.defineProperty(globalThis, 'location', originalLocation)
    else delete globalThis.location
    if (originalSession) Object.defineProperty(globalThis, 'sessionStorage', originalSession)
    else delete globalThis.sessionStorage
  })
  const fetch = t.mock.method(globalThis, 'fetch', async (url, options) => {
    calls.push({ url, ...options })
    return Response.json({ ok: true })
  })
  assert.deepEqual(await api('/api/state'), { ok: true })
  token = 'session-two'
  await api('/api/settings', { tunEnabled: false })
  assert.equal(calls[0].method, 'GET')
  assert.equal(calls[0].headers.Authorization, 'Bearer session-one')
  assert.deepEqual([calls[1].method, calls[1].headers.Authorization, calls[1].headers['Content-Type'], JSON.parse(calls[1].body)],
    ['POST', 'Bearer session-two', 'application/json', { tunEnabled: false }])
  assert.equal(calls[1].redirect, 'error')
  for (const path of ['https://external.invalid/api/state', '//example.invalid/api/state', '/api/../session.js']) {
    await assert.rejects(api(path), /本机应用/)
  }
  assert.equal(calls.length, 2)
  fetch.mock.mockImplementation(async () => Response.json({ error: '保存失败' }))
  await assert.rejects(api('/api/settings', {}), /保存失败/)
  fetch.mock.mockImplementation(async () => new Response('Unauthorized', { status: 401 }))
  await assert.rejects(api('/api/state'), /托盘/)
  token = ''
  await assert.rejects(api('/api/state'), /本机会话.*意构加速/)
})

function network(values) {
  return Object.fromEntries(Object.entries({
    proxyEnabled: true, systemProxyEnabled: false, tunEnabled: false, mixedPort: String(DEFAULT_MIXED_PORT), socksPort: '', httpPort: '', ...values
  }).map(([k, v]) => [k, typeof v === 'boolean' ? { checked: v } : { value: v }]))
}

test('settings use disabled port zero and reject configurations the desktop cannot apply', () => {
  assert.equal(DEFAULT_MIXED_PORT, 7897)
  assert.equal(networkOptions(network({})).mixedPort, 7897)
  assert.equal(networkOptions(network({})).socksPort, 0)
  assert.equal(networkOptions(network({ mixedPort: '', httpPort: '7891', systemProxyEnabled: true })).httpPort, 7891)
  assert.throws(() => networkOptions(network({ httpPort: '7897' })), /不同端口/)
  assert.throws(() => networkOptions(network({ mixedPort: '65536' })), /65535/)
  assert.throws(() => networkOptions(network({ proxyEnabled: false })), /本地代理或 TUN/)
  assert.throws(() => networkOptions(network({ mixedPort: '', socksPort: '1080', systemProxyEnabled: true })), /HTTP/)
})

test('bulk import carries original YAML and the explicit rules choice', async () => {
  const calls = []
  const transport = async (path, body) => { calls.push({ path, body }); return { count: 2, skippedRuleSets: 1 } }
  const payload = { name: 'nodes.yaml', content: 'proxies: []\nrules: []' }
  for (const choice of [false, true]) {
    const result = await importContent(transport, 'bulk', payload, choice)
    assert.deepEqual(result, { count: 2, skippedRuleSets: 1 })
    assert.deepEqual(calls.at(-1), { path: '/api/source/bulk', body: { ...payload, importRules: choice } })
  }
  await importContent(transport, 'source', payload, false)
  assert.deepEqual(calls.at(-1), { path: '/api/source/import', body: payload })
})

test('rules-only import previews server-normalized rules without saving settings or creating a node', async () => {
  const calls = []
  const content = 'rules:\n  - MATCH,SubscriptionGroup'
  const preview = { rules: ['MATCH,YG'], skippedRuleSets: 2 }
  const transport = async (path, body) => { calls.push({ path, body }); return preview }
  assert.deepEqual(await importContent(transport, 'rules', { name: 'test.yml', content }, false), preview)
  assert.deepEqual(calls, [{ path: '/api/policy/import', body: { content } }])
  assert.deepEqual(snapshotRules('DOMAIN-REGEX,foo #bar,YG\r\n\nMATCH,DIRECT'), ['DOMAIN-REGEX,foo #bar,YG', 'MATCH,DIRECT'])
  assert.throws(() => snapshotRules('rules:\n - MATCH,DIRECT'), /每行/)
  assert.throws(() => snapshotRules('  '), /为空/)
})

test('package export and original YAML export use different routes and extensions', async () => {
  const calls = []
  const transport = async (path, body) => {
    calls.push({ path, body })
    return path.endsWith('/package') ? { format: 'ygnode', name: '节点.conf', content: '{}' } : { format: 'yaml', name: '订阅.yml', content: 'rules: []' }
  }
  assert.deepEqual(await exportFile(transport, 'a', true), { name: '节点.ygnode', content: '{}' })
  assert.deepEqual(await exportFile(transport, 'b', false), { name: '订阅.yaml', content: 'rules: []' })
  assert.deepEqual(calls, [{ path: '/api/source/package', body: { id: 'a' } }, { path: '/api/source/export', body: { id: 'b' } }])
  await assert.rejects(exportFile(async () => ({ format: 'yaml', name: '订阅', content: 'rules: []' }), 'b', true), /格式/)
})

test('latency distinguishes missing, failed and measured probes', () => {
  assert.equal(latencyText(undefined), '—')
  assert.equal(latencyText(-1), '超时')
  assert.equal(latencyText(0), '0 ms')
  assert.equal(latencyText(89), '89 ms')
  assert.equal(latencyLevel(undefined), 'none')
  assert.equal(latencyLevel(-1), 'timeout')
  assert.equal(latencyLevel(120), 'fast')
  assert.equal(latencyLevel(1500), 'moderate')
  assert.equal(latencyLevel(2400), 'slow')
})

test('traffic distinguishes zero from unavailable counters', () => {
  assert.equal(bytes(undefined), '—')
  assert.equal(bytes(0), '0 B')
  assert.equal(bytes(1536), '1.5 KiB')
  assert.equal(rateText(2048, true), '2 KiB/s')
  assert.equal(rateText(2048, false), '—')
})

test('local batches with identical names stay separate when reviewing cleanup counts', () => {
  const entries = [
    { batchID: 'a', batchName: 'Japan' }, { batchID: 'a', batchName: 'Japan' },
    { batchID: 'b', batchName: 'Japan' }, { id: 'manual' },
    { readOnly: true, batchID: 'a', batchName: 'Japan' }
  ]
  assert.deepEqual(importBatches(entries), [
    { id: 'b', name: 'Japan', count: 1 }, { id: 'a', name: 'Japan', count: 2 }
  ])
})

test('resolveRoute merges legacy #appearance hash into #settings and preserves sub-targets', () => {
  assert.deepEqual(resolveRoute('#appearance'), { page: 'settings', target: 'appearance' })
  assert.deepEqual(resolveRoute('appearance'), { page: 'settings', target: 'appearance' })
  assert.deepEqual(resolveRoute('#settings'), { page: 'settings', target: '' })
  assert.deepEqual(resolveRoute('#engine/groups'), { page: 'engine', target: 'groups' })
  assert.deepEqual(resolveRoute('#engine/diagnostics'), { page: 'engine', target: 'diagnostics' })
  assert.deepEqual(resolveRoute('#main'), { page: 'main', target: '' })
  assert.deepEqual(resolveRoute('#unknown'), { page: 'overview', target: '' })
  assert.deepEqual(resolveRoute(''), { page: 'overview', target: '' })
})

test('needsTakeoverWarning detects connected state without TUN or system proxy', () => {
  assert.equal(needsTakeoverWarning({ connected: false, traffic: { tun: false, systemProxy: false } }), false)
  assert.equal(needsTakeoverWarning({ connected: true, traffic: { tun: false, systemProxy: false } }), true)
  assert.equal(needsTakeoverWarning({ connected: true, traffic: { tun: true, systemProxy: false } }), false)
  assert.equal(needsTakeoverWarning({ connected: true, traffic: { tun: false, systemProxy: true } }), false)
  assert.equal(needsTakeoverWarning({ connected: true, settings: { tunEnabled: false, systemProxyEnabled: false } }), true)
  assert.equal(needsTakeoverWarning({ connected: true, settings: { tunEnabled: false, systemProxyEnabled: true } }), false)
})

test('buildTakeoverPatch produces valid settings patches with default port 7897 fallback', () => {
  assert.deepEqual(buildTakeoverPatch({ proxyEnabled: false, mixedPort: 0, httpPort: 0, socksPort: 0 }, 'systemProxy', true),
    { tunEnabled: false, systemProxyEnabled: true, proxyEnabled: true, mixedPort: 7897 })
  assert.deepEqual(buildTakeoverPatch({ proxyEnabled: true, mixedPort: 0, httpPort: 0, socksPort: 7897 }, 'systemProxy', true),
    { tunEnabled: false, systemProxyEnabled: true, mixedPort: 7898 })
  assert.deepEqual(buildTakeoverPatch({ proxyEnabled: false, mixedPort: 0, httpPort: 0, socksPort: 0 }, 'tun', false),
    { tunEnabled: false, systemProxyEnabled: true, proxyEnabled: true, mixedPort: 7897 })
  assert.deepEqual(buildTakeoverPatch({ proxyEnabled: true, mixedPort: 7897 }, 'tun', true),
    { tunEnabled: true, systemProxyEnabled: false })
})

test('leaving TUN and selecting system proxy both install an HTTP-capable listener', () => {
  const tun = { tunEnabled: true, systemProxyEnabled: false, proxyEnabled: true, httpPort: 8083, socksPort: 1080 }
  for (const [kind, enable] of [['tun', false], ['systemProxy', true]]) {
    const next = { ...tun, ...buildTakeoverPatch(tun, kind, enable) }
    assert.equal(next.tunEnabled, false)
    assert.equal(next.systemProxyEnabled, true)
    assert.equal(next.httpPort, 8083)
    assert.equal(next.mixedPort, undefined)
  }
  assert.deepEqual(buildTakeoverPatch({ ...tun, httpPort: 0, socksPort: 7897 }, 'tun', false),
    { tunEnabled: false, systemProxyEnabled: true, mixedPort: 7898 })
  assert.deepEqual(buildTakeoverPatch(tun, 'systemProxy', false), { systemProxyEnabled: false })
})

test('telemetry buffer enforces ring capacity, tracks timeouts and resets across sessions', () => {
  const buf = createTelemetryBuffer({ maxThroughput: 60, maxLatency: 46 })
  for (let i = 1; i <= 70; i++) {
    buf.pushSample({
      connected: true,
      rxRate: i * 100,
      txRate: i * 25,
      latencyMS: i % 10 === 0 ? -1 : 40 + i,
      startedAt: '2026-12-08T10:00:00Z'
    })
  }
  assert.equal(buf.downHistory.length, 60)
  assert.equal(buf.upHistory.length, 60)
  assert.equal(buf.latencySamples.length, 46)
  assert.equal(buf.downHistory[0], 1100)
  assert.equal(buf.downHistory.at(-1), 7000)
  const sum = buf.summary()
  assert.equal(sum.peakRate, 7000)
  assert.equal(sum.timeouts, 5)
  assert.equal(sum.latestLatency, -1)
  assert.equal(sum.minLatency, 65)
  assert.equal(sum.maxLatency, 109)

  buf.recordProbe(72)
  assert.equal(buf.summary().latestLatency, 72)

  // Session restart resets history cleanly
  buf.pushSample({ connected: true, rxRate: 512, txRate: 64, latencyMS: 55, startedAt: '2026-12-08T11:00:00Z' })
  assert.equal(buf.downHistory.length, 1)
  assert.equal(buf.latencySamples.length, 1)
  assert.equal(buf.summary().timeouts, 0)

  // Disconnecting clears series
  buf.pushSample({ connected: false })
  assert.equal(buf.downHistory.length, 0)
  assert.equal(buf.latencySamples.length, 0)
})

test('proxyShellCommand builds CMD and Bash terminal proxy snippets', () => {
  const settings = { proxyEnabled: true, mixedPort: 7897, httpPort: 0, socksPort: 0 }
  assert.equal(proxyShellCommand(settings, {}, 'cmd'),
    'set http_proxy=http://127.0.0.1:7897 && set https_proxy=http://127.0.0.1:7897 && set all_proxy=socks5://127.0.0.1:7897')
  assert.equal(proxyShellCommand(settings, {}, 'bash'),
    'export https_proxy=http://127.0.0.1:7897 http_proxy=http://127.0.0.1:7897 all_proxy=socks5://127.0.0.1:7897')
  assert.equal(proxyShellCommand({ proxyEnabled: false, mixedPort: 0 }, {}, 'cmd'), '')
})

test('debounce coalesces rapid calls and supports cancellation', async () => {
  const calls = []
  const fn = debounce(value => calls.push(value), 25)
  fn('a')
  fn('b')
  fn('c')
  await new Promise(r => setTimeout(r, 50))
  assert.deepEqual(calls, ['c'])
  fn('d')
  fn.cancel()
  await new Promise(r => setTimeout(r, 40))
  assert.deepEqual(calls, ['c'])
})

test('rebranded UI merges appearance into settings and unifies 136px sidebar', async () => {
  const [html, css, appCode, apiCode] = await Promise.all([
    readFile(new URL('../index.html', import.meta.url), 'utf8'),
    readFile(new URL('../style.css', import.meta.url), 'utf8'),
    readFile(new URL('../app.js', import.meta.url), 'utf8'),
    readFile(new URL('../api.js', import.meta.url), 'utf8')
  ])
  for (const text of [html, appCode, apiCode]) {
    assert.doesNotMatch(text, /YG VPN/)
  }
  assert.match(html, /<title>意构加速 · 概览<\/title>/)
  assert.doesNotMatch(html, /href="#appearance"/)
  assert.doesNotMatch(html, /<section id="appearance"/)
  assert.match(html, /<section id="settings"[\s\S]*id="appearance-card"[\s\S]*id="network-form"/)
  assert.match(css, /grid-template-columns:\s*136px\s+minmax\(0,\s*1fr\)/)
  assert.match(css, /aside\s*\{[\s\S]*background:\s*var\(--base\)/)
  assert.doesNotMatch(css, /backdrop-filter|counter-reset|--soft\b|--action\b|--on-action\b/)
  assert.match(appCode, /editDialogSeq/)
  assert.match(appCode, /placeNotice/)
})

test('api handles empty 204 responses, non-JSON 5xx errors and nested error objects', async t => {
  const originalLocation = Object.getOwnPropertyDescriptor(globalThis, 'location')
  const originalSession = Object.getOwnPropertyDescriptor(globalThis, 'sessionStorage')
  Object.defineProperty(globalThis, 'location', { configurable: true, value: { origin: 'http://127.0.0.1:18080' } })
  Object.defineProperty(globalThis, 'sessionStorage', { configurable: true, value: { getItem: key => key === 'yg-session' ? 'tok' : null } })
  t.after(() => {
    if (originalLocation) Object.defineProperty(globalThis, 'location', originalLocation)
    else delete globalThis.location
    if (originalSession) Object.defineProperty(globalThis, 'sessionStorage', originalSession)
    else delete globalThis.sessionStorage
  })
  const fetchMock = t.mock.method(globalThis, 'fetch', async () => new Response(null, { status: 204 }))
  assert.deepEqual(await api('/api/ping'), {})
  fetchMock.mock.mockImplementation(async () => new Response('<html>502 Bad Gateway</html>', { status: 502 }))
  await assert.rejects(api('/api/ping'), /HTTP 502/)
  fetchMock.mock.mockImplementation(async () => Response.json({ error: { message: '上游拒绝' } }, { status: 500 }))
  await assert.rejects(api('/api/ping'), /上游拒绝/)
})

test('model edge invariants: ports, socks-only shell, telemetry guards and bytes/export boundaries', async () => {
  // networkOptions: TUN-only with empty ports is valid; negative/float ports rejected
  assert.equal(networkOptions(network({ proxyEnabled: false, tunEnabled: true, mixedPort: '' })).tunEnabled, true)
  assert.throws(() => networkOptions(network({ mixedPort: '-1' })), /65535/)
  assert.throws(() => networkOptions(network({ mixedPort: '7897.5' })), /65535/)
  assert.throws(() => networkOptions(network({ proxyEnabled: true, tunEnabled: true, mixedPort: '' })), /至少填写一个/)

  // buildTakeoverPatch: invalid kind and socksPort=65535 boundary
  assert.throws(() => buildTakeoverPatch({}, 'other', true), /未知接管模式/)
  assert.equal(buildTakeoverPatch({ proxyEnabled: true, mixedPort: 0, httpPort: 0, socksPort: 65535 }, 'systemProxy', true).mixedPort, 7897)

  // proxyShellCommand: socks-only configuration emits only all_proxy
  const socksOnly = { proxyEnabled: true, mixedPort: 0, httpPort: 0, socksPort: 1080 }
  assert.equal(proxyShellCommand(socksOnly, {}, 'cmd'), 'set all_proxy=socks5://127.0.0.1:1080')
  assert.equal(proxyShellCommand(socksOnly, {}, 'bash'), 'export all_proxy=socks5://127.0.0.1:1080')

  // bytes & rateText guard against negative/non-finite inputs
  for (const bad of [-1, -Infinity, Infinity, NaN, null]) {
    assert.equal(bytes(bad), '—')
    assert.equal(rateText(bad, true), '—')
  }

  // exportFile fallback name & extension stripping
  assert.deepEqual(
    await exportFile(async () => ({ format: 'yaml', name: '', content: 'proxies: []' }), 'x', false),
    { name: 'yg-profile.yaml', content: 'proxies: []' }
  )

  // telemetry buffer ignores latencyMS=0, recordLatency=false, and non-finite rates
  const buf = createTelemetryBuffer({ maxThroughput: 4, maxLatency: 4 })
  buf.pushSample({ connected: true, rxRate: NaN, txRate: -50, latencyMS: 0, startedAt: 's1' })
  assert.deepEqual(buf.downHistory, [0])
  assert.deepEqual(buf.upHistory, [0])
  assert.deepEqual(buf.latencySamples, [])
  buf.pushSample({ connected: true, rxRate: 100, txRate: 20, latencyMS: 88, startedAt: 's1', recordLatency: false })
  assert.deepEqual(buf.latencySamples, [])
  buf.pushSample({ connected: false })
  buf.pushSample({ connected: false })
  assert.deepEqual(buf.downHistory, [])
})
