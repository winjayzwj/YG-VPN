// All authenticated traffic terminates at the local app, including redirects.
export async function api(path, body) {
  const url = new URL(path, location.origin)
  if (url.origin !== location.origin || !url.pathname.startsWith('/api/')) {
    throw new Error('请求地址必须属于本机应用。')
  }
  const token = sessionStorage.getItem('yg-session')
  if (!token) throw new Error('本机会话已结束。请从意构加速托盘菜单重新打开窗口。')
  const headers = { Accept: 'application/json', Authorization: 'Bearer ' + token }
  const options = { method: 'GET', headers, cache: 'no-store', redirect: 'error', credentials: 'same-origin' }
  if (body !== undefined) {
    options.method = 'POST'
    headers['Content-Type'] = 'application/json'
    options.body = JSON.stringify(body)
  }
  const response = await fetch(url.href, options)
  if (response.status === 401 && !response.headers.get('Content-Type')?.includes('application/json')) {
    throw new Error('本机会话已失效，请从托盘重新打开窗口。')
  }
  const raw = await response.text()
  let result
  try { result = raw ? JSON.parse(raw) : {} } catch {
    throw new Error('本机服务返回了无法读取的响应（HTTP ' + response.status + '）。')
  }
  if (!response.ok || result?.error) {
    const message = result?.message || result?.error?.message || result?.error
    throw new Error(typeof message === 'string' ? message :
      response.status === 401 ? '本机会话已失效，请从托盘重新打开窗口。' : '请求失败（HTTP ' + response.status + '）。')
  }
  return result
}
