import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'

const data = await readFile(new URL('../model.js', import.meta.url))
const { buildTakeoverPatch, connectionLabel } = await import('data:text/javascript;base64,' + data.toString('base64'))

test('the window requests a single control without authorizing a second takeover', () => {
  assert.deepEqual(buildTakeoverPatch('tun',false),{tunEnabled:false})
  assert.deepEqual(buildTakeoverPatch('tun',true),{tunEnabled:true})
  assert.deepEqual(buildTakeoverPatch('systemProxy',true),{systemProxyEnabled:true})
})
test('a running core or a successful line check alone never establishes global coverage', () => {
  for(const traffic of [{}, {latencyMS:22}, {health:'unknown'}, {health:'healthy',mode:'direct'}, {health:'healthy',systemProxy:false,tun:false}]) {
    assert.notEqual(connectionLabel(true,traffic), '已连接')
  }
})
