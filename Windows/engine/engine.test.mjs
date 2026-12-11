import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'

const source = await readFile(new URL('./engine.js', import.meta.url), 'utf8')
const { groupCategory, visibleMembers } = await import('data:text/javascript;base64,' + Buffer.from(source).toString('base64'))

test('categories preserve priority, word boundaries and subscription first group', () => {
  assert.equal(groupCategory('Apple TV', 3), '流媒体')
  assert.equal(groupCategory('Google Gemini', 1), 'AI')
  assert.equal(groupCategory('Taiwan 01', 2), '其他')
  assert.equal(groupCategory('节点池', 0), '主代理')
})

test('group and member searches intersect, latency ties keep source order', () => {
  const g = { name: 'AI 服务', all: ['JP 2', 'HK 10', 'JP 1', 'HK 2', 'JP 3'] }
  const ms = new Map([['JP 2', 50], ['JP 1', 20], ['JP 3', 20], ['HK 10', 0]])
  assert.deepEqual(visibleMembers(g, 'ai', 'jp', 'latency', ms), ['JP 1', 'JP 3', 'JP 2'])
  assert.deepEqual(visibleMembers(g, 'HK', '', 'name', ms), ['HK 2', 'HK 10'])
  assert.deepEqual(visibleMembers(g, 'HK', 'JP', 'source', ms), [])
  assert.equal(g.all[0], 'JP 2')
})

test('latency sorting places timed-out and unmeasured members after measured nodes', () => {
  const g = { name: 'Proxies', all: ['Timeout A', 'Slow B', 'Unmeasured C', 'Fast D'] }
  const ms = new Map([['Timeout A', 0], ['Slow B', 180], ['Fast D', 45]])
  assert.deepEqual(visibleMembers(g, '', '', 'latency', ms), ['Fast D', 'Slow B', 'Timeout A', 'Unmeasured C'])
  assert.doesNotMatch(source, /YG VPN/)
})

test('groupCategory enforces word boundaries and category precedence', () => {
  assert.equal(groupCategory('my-ai-node', 2), 'AI')
  assert.equal(groupCategory('Taiwan', 2), '其他')
  assert.equal(groupCategory('auto-select', 2), '主代理')
  assert.equal(groupCategory('automation-lab', 2), '其他')
  // AI beats streaming/comms/main when keywords collide
  assert.equal(groupCategory('Netflix Claude Proxy', 0), 'AI')
  assert.equal(groupCategory('YouTube Telegram', 1), '流媒体')
})

test('visibleMembers handles empty groups, whitespace queries and invalid latencies', () => {
  const empty = { name: 'Empty', all: [] }
  assert.deepEqual(visibleMembers(empty, 'x', '', 'latency', new Map()), [])
  const g = { name: 'Nodes', all: ['Node 10', 'Node 2', 'Node 1'] }
  const ms = new Map([['Node 10', -5], ['Node 2', Number.NaN], ['Node 1', 30]])
  assert.deepEqual(visibleMembers(g, '  node  ', '  ', 'latency', ms), ['Node 1', 'Node 10', 'Node 2'])
  assert.deepEqual(visibleMembers(g, '', '  node  ', 'name', ms), ['Node 1', 'Node 2', 'Node 10'])
})
