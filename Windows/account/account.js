const prefix = '/api/account/'
const avatarNames = '柴犬 大熊猫 橘猫 垂耳兔 狐狸 小企鹅 小棕熊 考拉 柯基 水豚 小熊猫 海豹 青蛙 小黄鸭 小猪 小绵羊 小奶牛 小狮子 小老虎 猫头鹰 小象 小恐龙 小鲸鱼 小章鱼 海獭 小刺猬 羊驼 浣熊 树懒 仓鼠'.split(' ')

function el(tag, text, css) {
  const item = document.createElement(tag)
  if (text != null) item.textContent = text
  if (css) item.className = css
  return item
}

function field(form, label, type, value = '', required = true) {
  const wrap = el('label', label)
  const input = document.createElement('input')
  input.type = type
  input.required = required
  if (type !== 'file') input.value = value
  wrap.append(input)
  form.append(wrap)
  return input
}

function card(parent, title) {
  const section = el('section', null, 'card')
  section.append(el('h2', title))
  parent.append(section)
  return section
}

function row(parent, title, detail) {
  const line = el('div', null, 'line')
  const description = el('div')
  description.append(el('strong', title), el('small', detail, 'numeric'))
  const actions = el('div', null, 'actions')
  line.append(description, actions)
  parent.append(line)
  return actions
}

function button(parent, title, run, css) {
  const b = el('button', title, css)
  b.type = 'button'
  b.addEventListener('click', run)
  parent.append(b)
  return b
}

function makeForm(parent, label) {
  const form = el('form', null, 'tools')
  form.setAttribute('aria-label', label)
  parent.append(form)
  return form
}

function submit(form, title, run) {
  const b = el('button', title, 'primary')
  b.type = 'submit'
  form.append(b)
  form.addEventListener('submit', e => { e.preventDefault(); run() })
}

function humanBytes(value = 0) {
  const n = Number(value)
  if (!Number.isFinite(n) || n < 0) return '—'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  const i = Math.min(units.length - 1, n > 0 ? Math.max(0, Math.floor(Math.log2(n) / 10)) : 0)
  return (n / (1024 ** i)).toLocaleString('zh-CN', { maximumFractionDigits: i ? 1 : 0 }) + ' ' + units[i]
}

function date(value) {
  if (!value) return '—'
  const parsed = new Date(value)
  return Number.isNaN(parsed.getTime()) ? '—' : parsed.toLocaleString()
}

function usage(t) {
  return t ? [t.periodMonth, '下载 ' + humanBytes(t.rxBytes), '上传 ' + humanBytes(t.txBytes)].filter(Boolean).join(' · ') : '暂无流量记录'
}

const accountState = api => api(prefix + 'state')

async function mount(root, api, refresh, draw, readState = accountState) {
  const section = el('div')
  const status = el('p', '', 'muted')
  status.setAttribute('role', 'status')
  const view = el('div')
  section.append(status, view)
  root.replaceChildren(section)
  let pending = false, stamp = '', edited = false, previousIdentity = '', polling = false, sequence = 0
  view.addEventListener('input', () => { edited = true })
  async function load(automatic = false) {
    const ticket = ++sequence
    const s = await readState(api)
    if (ticket !== sequence || !root.contains(section) || (automatic && pending)) return
    const identity = s.loggedIn ? s.user.id + '/' + s.device.id : ''
    const nextStamp = JSON.stringify(s)
    if (automatic && (stamp === nextStamp || (edited && previousIdentity === identity))) return
    previousIdentity = identity
    stamp = nextStamp
    edited = false
    view.replaceChildren()
    draw(view, s, api, act)
  }
  async function act(work, message) {
    if (pending) return
    pending = true
    ++sequence
    view.inert = true
    status.textContent = '处理中…'
    let failure
    try {
      const result = await work()
      status.textContent = result?.warning || (typeof message === 'function' ? message(result) : message || '已保存')
    } catch (err) {
      failure = err
      status.textContent = err.message
    }
    try {
      await refresh?.()
      if (!failure) await load()
      else {
        // A rejected credential refresh can end the session; a failed sync can follow a successful login.
        const s = await readState(api)
        if (root.contains(section) && view.dataset.loggedIn !== String(s.loggedIn)) {
          previousIdentity = s.loggedIn ? s.user.id + '/' + s.device.id : ''
          stamp = JSON.stringify(s)
          edited = false
          view.replaceChildren()
          draw(view, s, api, act)
        }
      }
    } catch (err) {
      if (!failure) status.textContent = err.message
      failure = failure || err
    } finally {
      view.inert = false
      pending = false
      status.className = failure ? 'issue' : 'muted'
    }
  }
  await load()
  async function poll() {
    if (pending || polling || document.hidden || !section.isConnected) return
    polling = true
    try {
      await load(true)
      if (!pending && status.className === 'issue') {
        status.className = 'muted'
        status.textContent = ''
      }
    } catch (err) {
      status.className = 'issue'
      status.textContent = err.message
    }
    finally { polling = false }
  }
  const timer = window.setInterval(poll, 10000)
  document.addEventListener('visibilitychange', poll)
  return () => {
    window.clearInterval(timer)
    document.removeEventListener('visibilitychange', poll)
  }
}

async function preview(api, img, id) {
  img.dataset.id = id
  img.hidden = !id
  img.removeAttribute('src')
  if (!id) return
  try {
    const { image } = await api(prefix + 'avatar?id=' + encodeURIComponent(id))
    if (img.dataset.id === id && image?.startsWith('data:image/jpeg;base64,')) img.src = image
  } catch {
    if (img.dataset.id === id) img.hidden = true
  }
}

function drawAccount(root, s, api, act) {
  root.dataset.loggedIn = String(s.loggedIn)
  if (!s.loggedIn) {
    const form = makeForm(card(root, '登录意构加速'), '登录')
    const server = field(form, '控制面网址', 'url', s.serverURL)
    const id = field(form, '账号或邮箱', 'text', s.identifier)
    id.autocomplete = 'username'
    const pw = field(form, '密码', 'password')
    pw.autocomplete = 'current-password'
    const remember = field(form, '记住账号', 'checkbox', '', false)
    remember.checked = Boolean(s.identifier)
    submit(form, '登录并同步', () => act(() => api(prefix + 'login', { identifier: id.value, password: pw.value, serverURL: server.value, remember: remember.checked }), '已登录并同步'))
    return
  }
  const u = s.user
  const identity = card(root, u.username)
  identity.append(el('p', [u.email, u.role, '到期 ' + (u.expiresAt ? date(u.expiresAt) : '长期有效')].filter(Boolean).join(' · ')),
    el('p', usage(u.monthlyTraffic), 'numeric'),
    el('small', s.syncedAt ? '最近同步 ' + date(s.syncedAt) : '尚未完成首次同步'))
  const actions = el('div', null, 'actions')
  identity.append(actions)
  button(actions, '同步账户与线路', () => act(() => api(prefix + 'sync', {}), '已同步'), 'primary small')
  button(actions, '退出账号', () => {
    if (window.confirm('退出此账号并断开正在使用的账户线路？')) act(() => api(prefix + 'logout', {}), '已退出')
  }, 'danger small')

  const profile = makeForm(card(root, '个人资料'), '编辑个人资料')
  const username = field(profile, '用户名', 'text', u.username)
  username.pattern = '[A-Za-z0-9._@\\-]{2,64}'
  const label = el('label', '头像')
  const select = document.createElement('select')
  select.add(new Option('默认头像', ''))
  avatarNames.forEach((name, i) => select.add(new Option(name, 'A' + String(i + 1).padStart(2, '0'))))
  select.value = u.avatarId || ''
  label.append(select)
  const img = el('img', null, 'avatar-preview')
  img.alt = ''
  img.width = img.height = 44
  profile.append(label, img)
  preview(api, img, select.value)
  select.onchange = () => preview(api, img, select.value)
  submit(profile, '保存资料', () => act(() => api(prefix + 'profile', { username: username.value, avatarId: select.value }), '个人资料已更新'))

  const devices = card(root, '登录设备（' + s.devices.length + ' / ' + u.maxDevices + '）')
  for (const d of s.devices) {
    const controls = row(devices, d.deviceName + (d.isCurrent ? ' · 本机' : ''), [d.osVersion, d.tunnelIP, '最近在线 ' + date(d.lastSeenAt), usage(d.monthlyTraffic)].filter(Boolean).join(' · '))
    if (!d.isCurrent) button(controls, '移除设备', () => {
      if (window.confirm('移除设备「' + d.deviceName + '」并撤销其会话？')) act(() => api(prefix + 'devices/revoke', { id: d.id }), '设备已移除')
    }, 'danger small')
  }

  const nodes = card(root, '账户节点')
  if (!s.nodes.length) nodes.append(el('p', '尚未分配节点。', 'muted'))
  for (const n of s.nodes) {
    const t = n.monthlyTraffic
    const quota = n.monthlyQuotaBytes ? '本月 ' + humanBytes(t?.totalBytes) + ' / ' + humanBytes(n.monthlyQuotaBytes) : ''
    const detail = [n.regionCode, n.serverLabel, n.exitIP, n.protocols?.join(' / '), t ? usage(t) : '', n.latencyMs != null ? n.latencyMs + ' ms' : '', quota, n.status === 'maintenance' ? '维护中' : n.issue].filter(Boolean)
    const controls = row(nodes, n.name + (n.isDefault ? ' · 默认' : ''), detail.join(' · '))
    if (n.contentHash) button(controls, '选用', () => act(() => api('/api/source/select', { id: n.id }), '已选用节点'), 'small')
  }

  const change = makeForm(card(root, '修改密码'), '修改密码')
  const current = field(change, '当前密码', 'password')
  current.autocomplete = 'current-password'
  const next = field(change, '新密码', 'password')
  next.autocomplete = 'new-password'; next.minLength = 6
  const repeat = field(change, '确认新密码', 'password')
  repeat.autocomplete = 'new-password'
  repeat.oninput = () => repeat.setCustomValidity('')
  next.oninput = () => repeat.setCustomValidity('')
  submit(change, '改密并注销其他设备', () => {
    if (repeat.value !== next.value) {
      repeat.setCustomValidity('两次输入的新密码不同'); repeat.reportValidity(); return
    }
    act(() => api(prefix + 'password', { currentPassword: current.value, newPassword: next.value }), v => '密码已更新，已注销其他设备 ' + v.revokedOtherDevices + ' 台')
  })
}

function subscriptionName(name) {
  if (!/^https?:\/\//i.test(name || '')) return name
  try { return new URL(name).hostname } catch { return '远程订阅' }
}

export async function subscriptionState(api) {
  const [account, desktop] = await Promise.all([accountState(api), api('/api/state')])
  const sources = desktop.sources || []
  const byID = new Map()
  for (const s of account.subscriptions || []) {
    byID.set(s.id, {
      id: s.id, name: subscriptionName(s.name), kind: s.kind, issue: s.issue, host: s.host,
      actions: s.kind === 'cloud' ? null : prefix + 'subscriptions/',
      viaProxy: Boolean(s.viaProxy || s.proxyPort), updatedAt: s.updatedAt, expireAt: s.expireAt,
      proxyCount: s.proxyCount || 0, groupCount: s.groupCount || 0, ruleCount: s.ruleCount || 0,
      totalBytes: s.totalBytes, uploadBytes: s.uploadBytes, downloadBytes: s.downloadBytes
    })
  }
  for (const s of sources) {
    // The node library also lists account-owned sources as readOnly.
    if (s.readOnly || !(s.remote || s.format === 'yaml' || s.kind === 'yaml')) continue
    const u = s.usage || {}
    byID.set(s.id, {
      id: s.id, name: subscriptionName(s.name), kind: s.remote ? 'url' : 'file', actions: '/api/source/',
      viaProxy: Boolean(s.viaProxy), updatedAt: s.updatedAt, expireAt: u.expire ? u.expire * 1000 : null,
      totalBytes: u.total, uploadBytes: u.upload, downloadBytes: u.download
    })
  }
  const selected = desktop.selected || ''
  return {
    loggedIn: account.loggedIn, user: account.user, device: account.device,
    selected, selectedName: subscriptionName(sources.find(s => s.id === selected)?.name) || byID.get(selected)?.name,
    subscriptions: Array.from(byID.values())
  }
}

export async function refreshSubscription(api, item, viaProxy) {
  const body = { id: item.id, viaProxy }
  if (item.actions === prefix + 'subscriptions/') {
    let port = 0
    if (viaProxy) {
      const { connected, settings } = await api('/api/state')
      if (connected && settings?.proxyEnabled) port = settings.mixedPort || settings.httpPort || 0
    }
    body.proxyPort = port
  }
  return api(item.actions + 'refresh', body)
}

function drawSubscriptions(root, s, api, act) {
  root.dataset.loggedIn = String(s.loggedIn)
  const imports = card(root, '导入订阅')
  const remote = makeForm(imports, '导入远程订阅')
  const url = field(remote, '订阅网址', 'url')
  url.autocomplete = 'off'
  const name = field(remote, '名称（可选）', 'text', '', false)
  const proxied = field(remote, '优先通过代理拉取（断开时直连）', 'checkbox', '', false)
  submit(remote, '导入网址', () => act(() => api('/api/source/import', {
    url: url.value.trim(), name: name.value.trim(), viaProxy: proxied.checked
  }), '订阅已导入'))

  const local = makeForm(imports, '导入本地订阅')
  const file = field(local, 'Clash YAML 文件', 'file')
  file.accept = '.yaml,.yml'
  submit(local, '导入文件', () => act(async () => {
    const f = file.files[0]
    if (!f || f.size > 16 * 1024 * 1024) throw new Error('请选择不超过 16 MiB 的 Clash YAML 文件。')
    return api('/api/source/import', { name: f.name.replace(/\.ya?ml$/i, ''), content: await f.text() })
  }, '订阅已导入'))

  const list = card(root, '订阅列表')
  list.append(el('p', '当前来源 · ' + (s.selectedName || '尚未选择'), 'muted'))
  if (s.loggedIn) button(list, '同步公司订阅', () => act(() => api(prefix + 'sync', {}), '公司订阅已同步'), 'small')
  if (!s.subscriptions.length) list.append(el('p', '暂无订阅。', 'muted'))
  for (const item of s.subscriptions) {
    const kind = { cloud: '公司分配', url: '远程订阅', file: '本地文件' }[item.kind]
    const details = [kind, item.host, item.issue, item.proxyCount != null && item.proxyCount + ' 个节点', item.groupCount != null && item.groupCount + ' 个策略组', item.ruleCount != null && item.ruleCount + ' 条规则',
      item.totalBytes || item.uploadBytes || item.downloadBytes ? '已用 ' + humanBytes((item.uploadBytes || 0) + (item.downloadBytes || 0)) + (item.totalBytes ? ' / ' + humanBytes(item.totalBytes) : '') : '',
      item.expireAt ? '到期 ' + date(item.expireAt) : '', '更新 ' + date(item.updatedAt)]
    const controls = row(list, item.name, details.filter(Boolean).join(' · '))
    if (item.id === s.selected) controls.append(el('span', '已选用', 'chip chip-accent'))
    else button(controls, '选用', () => act(() => api('/api/source/select', { id: item.id }), '已选用订阅'), 'small')
    if (!item.actions) continue
    if (item.kind === 'url') {
      const proxy = field(controls, '优先通过代理刷新', 'checkbox', '', false)
      proxy.checked = item.viaProxy
      button(controls, '刷新', () => act(() => refreshSubscription(api, item, proxy.checked), '订阅已刷新'), 'small')
    }
    button(controls, '改名', () => {
      const value = window.prompt('订阅名称', item.name)
      if (value != null && value !== item.name) act(() => api(item.actions + 'rename', { id: item.id, name: value }), '订阅已改名')
    }, 'small')
    button(controls, '删除', () => {
      if (window.confirm('删除本机订阅「' + item.name + '」？')) act(() => api(item.actions + 'delete', { id: item.id }), '订阅已删除')
    }, 'danger small')
  }
}

export function mountAccount(root, api, refresh) { return mount(root, api, refresh, drawAccount) }
export function mountSubscriptions(root, api, refresh) { return mount(root, api, refresh, drawSubscriptions, subscriptionState) }
