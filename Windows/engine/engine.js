// Keep the same classification precedence as the macOS subscription group browser.
const categoryWords = [
  ['AI', 'openai chatgpt gemini claude codex antigravity copilot perplexity anthropic bing deepseek grok aigc 人工智能 cursor midjourney bard poe'],
  ['流媒体', 'netflix hbo disney youtube bilibili bahamut mytvsuper spotify tiktok appletv twitch prime hulu media 媒体 港台番剧 港澳台 番剧 哔哩哔哩 巴哈姆特 奈飞 油管 emby abema dazn niconico viu iqiyi youku music'],
  ['通讯与常用', 'telegram discord twitter google microsoft apple github paypal steam whatsapp line meta facebook instagram 电报 谷歌 微软 苹果 推特 社交 通讯 slack reddit linkedin notion dropbox onedrive'],
  ['主代理', 'proxies proxy 节点选择 自动选择 故障转移 手动切换 手动选择 负载均衡 global 漏网之鱼 兜底 主力 默认代理 fallback url-test select final']
]
export function groupCategory(name, index) {
  const text = name.toLowerCase()
  for (const [category, words] of categoryWords) {
    if (words.split(' ').some(w => text.includes(w))) return category
    if (category === 'AI' && /(?:^|[^a-z0-9])ai(?:$|[^a-z0-9])/.test(text)) return category
    if (category === '流媒体' && text.includes('apple tv')) return category
    if (category === '主代理' && /(?:^|[^a-z0-9])auto(?:$|[^a-z0-9])/.test(text)) return category
  }
  return index === 0 ? '主代理' : '其他'
}
const match = (name, query) => name.toLocaleLowerCase().includes(query.trim().toLocaleLowerCase())

export function visibleMembers(group, globalQuery, localQuery, sort, measured) {
  const groupMatches = match(group.name, globalQuery)
  const members = group.all.filter(name => (groupMatches || match(name, globalQuery)) && match(name, localQuery))
  if (sort === 'name') members.sort((a, b) => a.localeCompare(b, 'zh-CN', { numeric: true }))
  if (sort === 'latency') {
    const latency = name => measured.get(name) > 0 ? measured.get(name) : Infinity
    members.sort((a, b) => latency(a) - latency(b))
  }
  return members
}

function makeChevron() {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg')
  svg.setAttribute('viewBox', '0 0 24 24')
  svg.setAttribute('aria-hidden', 'true')
  svg.setAttribute('class', 'pg-chevron')
  const path = document.createElementNS(svg.namespaceURI, 'path')
  path.setAttribute('d', 'M9 6l6 6-6 6')
  path.setAttribute('fill', 'none')
  path.setAttribute('stroke', 'currentColor')
  path.setAttribute('stroke-width', '2')
  path.setAttribute('stroke-linecap', 'round')
  path.setAttribute('stroke-linejoin', 'round')
  svg.append(path)
  return svg
}

function delayLevel(ms) {
  if (ms === undefined || ms === null) return 'none'
  if (ms <= 0) return 'timeout'
  if (ms <= 1000) return 'fast'
  if (ms <= 2000) return 'moderate'
  return 'slow'
}

// The application shell supplies its authenticated, same-origin JSON client.
export async function mountEngine(root, api, refresh) {
  const call = (path, body) => api('/api/engine/' + path, body)
  function el(tag, text, cls) {
    const node = document.createElement(tag)
    if (text !== undefined) node.textContent = text
    if (cls) node.className = cls
    return node
  }
  let alive = true, active = false, pending = false, paused = false
  let page = 0, rulesRequest = 0, providersRequest = 0, reportRequest = 0, queryTimer, groupQueryTimer, stamp = '', rxBase = 0, txBase = 0
  const memberTimers = new Set()
  const message = el('p', '', 'issue')
  message.setAttribute('role', 'status')
  const rootBody = el('div')
  root.replaceChildren(message, rootBody)

  function button(title, task, cls) {
    const b = el('button', title, cls)
    b.type = 'button'
    b.onclick = async e => {
      e?.stopPropagation?.()
      b.disabled = true
      message.textContent = ''
      try { await task() } catch (error) { if (alive) message.textContent = error.message }
      finally { b.disabled = false }
    }
    return b
  }
  function card(title) {
    const box = el('section', undefined, 'card')
    box.append(el('h2', title))
    rootBody.append(box)
    return box
  }
  function row(...items) {
    const box = el('div', undefined, 'line')
    box.append(...items)
    return box
  }
  function format(value) {
    if (!Number.isFinite(value)) return '—'
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
    const i = Math.min(4, Math.max(0, Math.floor(Math.log2(Math.max(1, value)) / 10)))
    return (value / 1024 ** i).toLocaleString('zh-CN', { maximumFractionDigits: 1 }) + ' ' + units[i]
  }

  const usage = card('本次连接流量')
  const usageGrid = el('div', undefined, 'engine-usage-grid')
  const rates = el('strong', '—', 'numeric')
  const totals = el('strong', '—', 'numeric')
  const peer = el('strong', '未连接')
  const statBox = (label, valueEl) => {
    const box = el('div', undefined, 'engine-stat')
    box.append(el('span', label), valueEl)
    return box
  }
  usageGrid.append(statBox('实时速率', rates), statBox('累计流量', totals), statBox('链路信息', peer))
  const pause = button('暂停显示', () => {
    paused = !paused
    pause.textContent = paused ? '继续显示' : '暂停显示'
    if (!paused) return updateStatus()
  }, 'small')
  const resetBase = button('从现在计量', async () => {
    const st = await call('stats')
    rxBase = st.rxBytes; txBase = st.txBytes; stamp = st.startedAt
    paused = false; pause.textContent = '暂停显示'; displayUsage(st)
  }, 'small')
  const usageActions = el('div', undefined, 'actions')
  usageActions.append(pause, resetBase)
  usage.append(usageGrid, usageActions)

  function displayUsage(st) {
    if (stamp !== st.startedAt) { rxBase = 0; txBase = 0; stamp = st.startedAt }
    rates.textContent = '↓ ' + format(st.rxRate) + '/s · ↑ ' + format(st.txRate) + '/s'
    totals.textContent = '↓ ' + format(Math.max(0, st.rxBytes - rxBase)) + ' · ↑ ' + format(Math.max(0, st.txBytes - txBase))
    peer.textContent = st.running ? [st.primaryGroup, st.exitIP, st.latencyMS > 0 ? st.latencyMS + ' ms' : '', st.tun ? 'TUN' : '', st.bridge].filter(Boolean).join(' · ') : (st.lastError || '未连接')
  }

  let previewRequest
  function preview() {
    return previewRequest ??= api('/api/preview').catch(error => { previewRequest = undefined; throw error })
  }

  const groupCard = card('代理组'), groups = el('div', undefined, 'pg-list')
  const globalQuery = el('input'), category = el('select')
  groupCard.id = 'engine-groups'
  globalQuery.type = 'search'; globalQuery.placeholder = '搜索代理组或成员'; globalQuery.setAttribute('aria-label', globalQuery.placeholder)
  category.setAttribute('aria-label', '代理组分类')
  const toolbar = el('div', undefined, 'pg-toolbar')
  toolbar.append(globalQuery, category, button('刷新代理组', async () => {
    previewRequest = undefined
    await Promise.all([loadGroups(), loadRules()])
  }, 'small'))
  groupCard.append(toolbar, groups)

  let items = [], selectedSource = '', loadGeneration = 0, renderGen = 0
  const measured = new Map(), preferences = new Map()

  function clearMemberTimers() {
    for (const id of memberTimers) clearTimeout(id)
    memberTimers.clear()
  }

  function renderGroups() {
    const gen = ++renderGen
    clearMemberTimers()
    const text = globalQuery.value.trim()
    const categories = ['全部', '主代理', 'AI', '流媒体', '通讯与常用', '其他']
    const counts = new Map()
    for (const g of items) counts.set(g.category, (counts.get(g.category) || 0) + 1)
    const previous = category.value
    category.replaceChildren()
    for (const c of categories) {
      if (c !== '全部' && !counts.has(c)) continue
      const opt = el('option', c + ' (' + (c === '全部' ? items.length : counts.get(c)) + ')')
      opt.value = c; category.append(opt)
    }
    category.value = counts.has(previous) ? previous : '全部'
    groups.replaceChildren()

    let visibleGroupIndex = 0
    for (const g of items) {
      if (category.value !== '全部' && category.value !== g.category) continue
      const groupMatched = match(g.name, text)
      if (!groupMatched && !g.all.some(n => match(n, text))) continue
      let pref = preferences.get(g.name)
      if (!pref) {
        pref = { query: '', sort: 'source', open: visibleGroupIndex === 0 }
        preferences.set(g.name, pref)
      }
      visibleGroupIndex++

      const selectable = ['select', 'selector'].includes((g.type || '').toLowerCase())
      const isOpen = Boolean(text) || pref.open
      const panel = el('article', undefined, 'pg-card')
      panel.dataset.open = String(isOpen)

      const head = el('div', undefined, 'pg-head')
      const toggle = el('button', undefined, 'pg-toggle')
      toggle.type = 'button'
      toggle.setAttribute('aria-expanded', String(isOpen))
      const copy = el('div', undefined, 'pg-head-copy')
      const titleRow = el('div', undefined, 'pg-title-row')
      const countBadge = el('span', String(g.all.length), 'pg-count')
      titleRow.append(el('span', g.name, 'pg-title'), countBadge, el('span', g.category, 'chip'))
      const sub = el('span', [g.type, g.now || '未选择'].filter(Boolean).join(' · '), 'pg-sub')
      copy.append(titleRow, sub)
      toggle.append(makeChevron(), copy)

      const headActions = el('div', undefined, 'pg-head-actions')
      const collapse = el('div', undefined, 'pg-collapse')
      const collapseInner = el('div', undefined, 'pg-collapse-inner')
      const body = el('div', undefined, 'pg-body')
      const controls = el('div', undefined, 'pg-controls')
      const query = el('input'), sort = el('select'), output = el('output', '', 'pg-output'), grid = el('div', undefined, 'pg-grid')
      query.type = 'search'; query.value = pref.query; query.placeholder = '筛选本组成员'; query.setAttribute('aria-label', g.name + ' 成员筛选')
      sort.setAttribute('aria-label', g.name + ' 排序')
      for (const [value, title] of [['source', '订阅顺序'], ['latency', '延时优先'], ['name', '按名称']]) {
        const option = el('option', title); option.value = value; sort.append(option)
      }
      sort.value = pref.sort
      controls.append(query, sort)

      function renderMembers() {
        const list = visibleMembers(g, text, pref.query, pref.sort, measured)
        countBadge.textContent = String(list.length)
        grid.replaceChildren()
        if (!list.length) {
          grid.append(el('div', g.all.length ? '没有匹配的成员。' : '连接后读取提供者成员。', 'pg-empty'))
          return
        }
        for (const label of list) {
          const isSelected = g.now === label
          const tile = el('div', undefined, 'pg-node' + (isSelected ? ' is-selected' : '') + (selectable ? '' : ' is-readonly'))
          if (selectable) {
            tile.setAttribute('role', 'button')
            tile.tabIndex = 0
            tile.setAttribute('aria-pressed', String(isSelected))
          }
          const nameEl = el('span', label, 'pg-node-name')
          nameEl.title = label
          const meta = el('div', undefined, 'pg-node-meta')
          const ms = measured.get(label)
          const latEl = el('span', ms > 0 ? ms + ' ms' : ms === 0 ? '超时' : '', 'pg-latency numeric')
          latEl.dataset.level = delayLevel(ms)
          meta.append(latEl)

          if (active) {
            const pingBtn = button('测速', async () => {
              const { delay } = await call('delay', { name: label })
              measured.set(label, delay)
              if (!alive || gen !== renderGen) return
              latEl.textContent = delay > 0 ? delay + ' ms' : '超时'
              latEl.dataset.level = delayLevel(delay)
              output.textContent = label + ' · ' + (delay > 0 ? delay + ' ms' : '超时')
              if (pref.sort === 'latency') renderMembers()
            }, 'pg-ping-btn')
            pingBtn.setAttribute('aria-label', '测试 ' + label + ' 延迟')
            meta.append(pingBtn)
          }

          if (selectable) {
            const selectMember = async () => {
              if (tile.dataset.pending) return
              tile.dataset.pending = 'true'
              message.textContent = ''
              try {
                if (active) await call('select', { group: g.name, proxy: label, profileID: selectedSource })
                else await api('/api/preview/select', { id: selectedSource, group: g.name, proxy: label })
                previewRequest = undefined
                g.now = label
                if (alive && gen === renderGen) {
                  sub.textContent = [g.type, g.now].filter(Boolean).join(' · ')
                  output.textContent = (active ? '已切换至 ' : '已保存选择 ') + label
                }
                await loadGroups()
                await refresh()
              } catch (error) {
                if (alive) message.textContent = error.message
              } finally {
                delete tile.dataset.pending
              }
            }
            tile.addEventListener('click', selectMember)
            tile.addEventListener('keydown', e => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault()
                selectMember()
              }
            })
          }

          tile.append(nameEl, meta)
          grid.append(tile)
        }
      }

      if (active) {
        headActions.append(button('全组测速', async () => {
          const { delay } = await call('delay', { name: g.name, group: true })
          for (const [label, ms] of Object.entries(delay || {})) measured.set(label, ms)
          if (!alive || gen !== renderGen) return
          renderMembers()
          output.textContent = '全组测速完成'
        }, 'small'))
      }

      toggle.addEventListener('click', () => {
        const nextOpen = panel.dataset.open !== 'true'
        panel.dataset.open = String(nextOpen)
        toggle.setAttribute('aria-expanded', String(nextOpen))
        if (!text) pref.open = nextOpen
      })

      let localTimer = null
      query.oninput = () => {
        pref.query = query.value
        if (localTimer) { clearTimeout(localTimer); memberTimers.delete(localTimer) }
        localTimer = setTimeout(() => {
          memberTimers.delete(localTimer)
          localTimer = null
          if (alive) renderMembers()
        }, 120)
        memberTimers.add(localTimer)
      }
      sort.onchange = () => { pref.sort = sort.value; renderMembers() }

      renderMembers()
      head.append(toggle, headActions)
      body.append(controls, output, grid)
      collapseInner.append(body)
      collapse.append(collapseInner)
      panel.append(head, collapse)
      groups.append(panel)
    }

    if (!groups.childElementCount) {
      groups.append(el('div', items.length ? '没有匹配的代理组。' : selectedSource || active ? '当前配置没有代理组。' : '请先在节点库选择节点或订阅。', 'pg-empty'))
    }
  }

  globalQuery.oninput = () => {
    clearTimeout(groupQueryTimer)
    groupQueryTimer = setTimeout(() => { if (alive) renderGroups() }, 120)
  }
  category.onchange = renderGroups

  async function loadGroups() {
    const generation = ++loadGeneration, online = active
    const [snapshot, live] = await Promise.all([preview(), online ? call('proxies') : null])
    if (!alive || generation !== loadGeneration || online !== active) return
    if (selectedSource !== snapshot.id) { preferences.clear(); measured.clear(); globalQuery.value = ''; category.value = '全部' }
    selectedSource = snapshot.id
    const compiled = (snapshot.groups || []).filter(g => !g.hidden && g.name !== 'YG-DNS-PROXY')
    const byName = new Map(compiled.map(g => [g.name, g]))
    if (live) {
      for (const [name, p] of Object.entries(live)) {
        const ms = p.history?.at(-1)?.delay
        if (ms > 0 || ms === 0) measured.set(name, ms)
        if (!p.hidden && p.all?.length) byName.set(name, { ...p, name })
      }
    }
    items = Array.from(byName.values(), (g, i) => {
      const members = g.all || []
      const saved = snapshot.selections?.[g.name]
      const now = online ? g.now : members.includes(saved) ? saved : members[0]
      return { ...g, category: groupCategory(g.name, i), all: members, now }
    })
    renderGroups()
  }

  const providerCard = card('提供者'), providers = el('div')
  providerCard.append(providers)
  async function loadProviders() {
    const seq = ++providersRequest
    if (!active) { providers.textContent = '连接后可更新订阅的规则和代理提供者。'; return }
    const list = await call('providers')
    if (!alive || seq !== providersRequest) return
    providers.replaceChildren()
    for (const item of list) {
      providers.append(row(el('span', item.name + ' · ' + (item.kind === 'rules' ? '规则' : '代理')),
        el('small', item.lastError || (item.updatedAt ? new Date(item.updatedAt).toLocaleString() : ''), item.lastError ? 'issue' : ''),
        button('更新', async () => {
          await call('providers/refresh', { kind: item.kind, name: item.name })
          await Promise.all([loadProviders(), loadGroups(), loadRules()])
        }, 'small')))
    }
    if (!list.length) providers.textContent = '当前配置没有外部提供者。'
  }

  const ruleCard = card('生效规则'), search = el('input'), ruleList = el('ol'), count = el('output', '', 'numeric')
  ruleCard.id = 'engine-rules'
  search.type = 'search'; search.placeholder = '搜索域名、IP、类型或策略'; search.setAttribute('aria-label', '搜索生效规则')
  const prev = button('上一页', () => { if (page > 0) page--; return loadRules() }, 'small')
  const next = button('下一页', () => { page++; return loadRules() }, 'small')
  ruleCard.append(row(search, count), ruleList, row(prev, next))
  search.oninput = () => {
    page = 0; rulesRequest++; clearTimeout(queryTimer)
    queryTimer = setTimeout(() => loadRules().catch(e => { if (alive) message.textContent = e.message }), 120)
  }
  async function loadRules() {
    const seq = ++rulesRequest
    let data
    if (active) data = await call('rules?' + new URLSearchParams({ q: search.value, page: String(page) }))
    else {
      const snapshot = await preview(), filtered = (snapshot.rules || []).filter(rule => match(rule, search.value))
      data = { total: filtered.length, rules: filtered.slice(page * 100, (page + 1) * 100).map(payload => ({ payload })) }
    }
    if (!alive || seq !== rulesRequest) return
    count.textContent = (active ? '' : '离线预览 · ') + data.total + ' 条'
    ruleList.start = page * 100 + 1
    ruleList.replaceChildren(...data.rules.map(r => el('li', [r.type, r.payload, r.proxy].filter(Boolean).join(' · '))))
    prev.hidden = page === 0; next.hidden = (page + 1) * 100 >= data.total
  }

  const diagnostics = card('诊断与恢复'), report = el('pre')
  diagnostics.id = 'engine-diagnostics'
  async function loadReport() {
    const seq = ++reportRequest
    const result = await call('diagnostics')
    if (alive && seq === reportRequest) report.textContent = result.report
  }
  const diagActions = el('div', undefined, 'actions')
  diagActions.append(
    button('检查连接', async () => { if (active) await call('probe', {}); await updateStatus(); await loadReport() }, 'small'),
    button('复制报告', async () => { await loadReport(); await navigator.clipboard.writeText(report.textContent); message.textContent = '诊断报告已复制。' }, 'small'),
    button('断开并恢复系统代理', async () => { await call('restore', {}); await updateStatus(); await loadReport(); await refresh() }, 'small danger'),
    button('更新离线 GeoData', async () => {
      await call('geodata/update', {}); message.textContent = 'GeoData 已更新，下次连接时生效。'
    }, 'small')
  )
  diagnostics.append(diagActions, report)

  const ssh = card('SSH 中继'), credentials = el('details')
  credentials.append(el('summary', '设置本机 SSH 凭据'))
  function field(label, type) {
    const holder = el('label', label), input = el('input')
    input.type = type; holder.append(input); credentials.append(holder); return input
  }
  const host = field('SSH 主机', 'text'), user = field('SSH 用户', 'text'), port = field('端口', 'number')
  port.value = '22'; port.min = '1'; port.max = '65535'
  const key = field('SSH 私钥文件', 'file'), known = field('已核对的 known_hosts 文件', 'file')
  credentials.append(button('保存凭据', async () => {
    if (!key.files.length || !known.files.length) throw Error('请选择私钥和 known_hosts 文件。')
    if (key.files[0].size > 128 * 1024 || known.files[0].size > 512 * 1024) throw Error('凭据文件过大。')
    const [privateKey, knownHosts] = await Promise.all([key.files[0].text(), known.files[0].text()])
    await call('relay', { host: host.value.trim(), user: user.value.trim(), port: Number(port.value), privateKey, knownHosts })
    key.value = known.value = ''; credentials.open = false
    message.textContent = '中继凭据已使用当前 Windows 用户的密钥加密保存。'
  }, 'primary'))
  ssh.append(credentials)

  async function updateStatus(force = false) {
    if (pending) return
    pending = true
    try {
      const st = await call('status')
      if (!alive) return
      const changed = active !== st.running || stamp !== st.startedAt
      active = st.running
      if (!paused || changed) displayUsage(st)
      if (changed || force) {
        previewRequest = undefined
        page = 0
        await Promise.all([loadGroups(), loadProviders(), loadRules(), loadReport()])
      }
    } finally { pending = false }
  }
  await updateStatus(true).catch(e => { message.textContent = e.message })
  const timer = setInterval(() => {
    if (!document.hidden) updateStatus().catch(e => { if (alive) message.textContent = e.message })
  }, 2000)
  return () => {
    alive = false
    clearInterval(timer)
    clearTimeout(queryTimer)
    clearTimeout(groupQueryTimer)
    clearMemberTimers()
  }
}
