import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'

const code = await readFile(new URL('./account.js', import.meta.url), 'utf8')
const { subscriptionState, refreshSubscription } = await import('data:text/javascript;base64,' + Buffer.from(code).toString('base64'))

test('subscription list merges both stores by ID and exposes only display metadata', async () => {
  const cloud = { id: 'cloud:one', kind: 'cloud', name: 'Company', format: 'yaml' }
  const legacy = { id: 'local:old', kind: 'url', name: 'Previous', format: 'yaml', proxyPort: 7897 }
  const account = { loggedIn: true, subscriptions: [cloud, legacy] }
  const desktop = {
    selected: 'local:new',
    sources: [
      { ...cloud, readOnly: true }, { ...legacy, readOnly: true },
      {
        id: 'local:new', kind: 'yaml', name: 'https://feed.example/private?key=secret', remote: true,
        usage: { total: 300, upload: 10, download: 12, expire: 1800000000 }, content: 'raw secret', viaProxy: true
      },
      { id: 'local:file', format: 'yaml', name: 'Local file' },
      { id: 'local:remote', format: 'conf', remote: true, name: 'Remote source' },
      { id: 'local:node', format: 'conf', name: 'WireGuard' }
    ]
  }
  const state = await subscriptionState(async path => path === '/api/state' ? desktop : account)
  const rows = state.subscriptions
  assert.deepEqual(rows.map(s => s.id), ['cloud:one', 'local:old', 'local:new', 'local:file', 'local:remote'])
  assert.deepEqual(rows.map(s => s.actions), [null, '/api/account/subscriptions/', '/api/source/', '/api/source/', '/api/source/'])
  assert.equal(state.selectedName, 'feed.example')
  assert.equal(rows[1].viaProxy, true)
  assert.equal(rows[2].totalBytes, 300)
  assert.equal(rows[2].expireAt, 1800000000000)
  assert.doesNotMatch(JSON.stringify(state), /private|secret/)
})

test('refresh routes by owner and keeps the proxy preference across direct fallback', async () => {
  let connected = false
  const requests = []
  const api = async (path, body) => {
    if (path === '/api/state') return { connected, settings: { proxyEnabled: true, mixedPort: 7897 } }
    requests.push([path, body])
  }
  const legacy = { id: 'local:old', actions: '/api/account/subscriptions/' }
  await refreshSubscription(api, { id: 'local:new', actions: '/api/source/' }, true)
  await refreshSubscription(api, legacy, true)
  connected = true
  await refreshSubscription(api, legacy, true)
  await refreshSubscription(api, legacy, false)
  assert.deepEqual(requests, [
    ['/api/source/refresh', { id: 'local:new', viaProxy: true }],
    ['/api/account/subscriptions/refresh', { id: 'local:old', viaProxy: true, proxyPort: 0 }],
    ['/api/account/subscriptions/refresh', { id: 'local:old', viaProxy: true, proxyPort: 7897 }],
    ['/api/account/subscriptions/refresh', { id: 'local:old', viaProxy: false, proxyPort: 0 }]
  ])
})

test('account view uses rebranded 意构加速 copy without legacy YG VPN strings', () => {
  assert.match(code, /登录意构加速/)
  assert.doesNotMatch(code, /YG VPN/)
})

test('subscriptionState handles logged-out empty state and malformed URL names', async () => {
  const account = { loggedIn: false, subscriptions: [] }
  const desktop = {
    selected: 'bad-url',
    sources: [{ id: 'bad-url', kind: 'yaml', remote: true, name: 'http://[::1' }]
  }
  const state = await subscriptionState(async path => path === '/api/state' ? desktop : account)
  assert.equal(state.loggedIn, false)
  assert.equal(state.subscriptions.length, 1)
  assert.equal(state.subscriptions[0].name, '远程订阅')
  assert.equal(state.selectedName, '远程订阅')
})

test('refreshSubscription respects proxyEnabled=false and falls back to httpPort when mixedPort is 0', async () => {
  const requests = []
  let mockState = { connected: true, settings: { proxyEnabled: false, mixedPort: 7897, httpPort: 7898 } }
  const api = async (path, body) => {
    if (path === '/api/state') return mockState
    requests.push([path, body])
  }
  const item = { id: 'sub:1', actions: '/api/account/subscriptions/' }
  await refreshSubscription(api, item, true)
  mockState = { connected: true, settings: { proxyEnabled: true, mixedPort: 0, httpPort: 7898 } }
  await refreshSubscription(api, item, true)
  mockState = { connected: true, settings: { proxyEnabled: true, mixedPort: 0, httpPort: 0 } }
  await refreshSubscription(api, item, true)
  assert.deepEqual(requests, [
    ['/api/account/subscriptions/refresh', { id: 'sub:1', viaProxy: true, proxyPort: 0 }],
    ['/api/account/subscriptions/refresh', { id: 'sub:1', viaProxy: true, proxyPort: 7898 }],
    ['/api/account/subscriptions/refresh', { id: 'sub:1', viaProxy: true, proxyPort: 0 }]
  ])
})
