/* 演示版回放层：拦截 fetch，用录好的真实应答代替后端。
   由 webapp/export_static.py 生成（把 __SNAPSHOT__ 替换成真实数据）。 */
const SNAPSHOT = __SNAPSHOT__;

const READONLY_HINT = {
  error: '在线演示版是只读快照：新增 / 修改 / 删除 / 授权请本地运行 `python -X utf8 webapp/server.py`',
  kind: 'readonly',
};

function keyOf(method, path, body) {
  if (body && typeof body === 'object' && 'query' in body) {
    const tag = ['query', 'mode', 'user', 'limit'].map((k) => body[k] ?? '').join('|');
    return `${method} ${path} ${tag}`;
  }
  return `${method} ${path}`;
}

const realFetch = window.fetch.bind(window);

window.fetch = async (input, init = {}) => {
  const url = typeof input === 'string' ? input : input.url;
  const u = new URL(url, location.href);
  const method = (init.method || 'GET').toUpperCase();
  const body = init.body ? JSON.parse(init.body) : null;

  let key = keyOf(method, u.pathname + (u.search || ''), body);
  let payload = SNAPSHOT.cases[key];
  let status = 200;

  if (!payload && method !== 'GET') { payload = READONLY_HINT; status = 400; }
  if (!payload) { payload = { error: '演示版未收录这条应答，请本地运行完整服务' }; status = 404; }

  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
};

window.__DEMO__ = true;
window.__SNAPSHOT_TIME__ = SNAPSHOT.generated_at || '';
