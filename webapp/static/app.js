const CLIENT = location.origin;
const CLOUD = `${location.protocol}//${location.hostname}:5100`;

const state = { session: null, editing: null, auditKind: 'cloud' };

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g,
  (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const kb = (n) => (n / 1024).toFixed(1) + ' KB';

async function req(base, path, opts = {}) {
  const init = { method: opts.method || (opts.body ? 'POST' : 'GET'), headers: {} };
  if (opts.body) {
    init.headers['Content-Type'] = 'application/json; charset=utf-8';
    init.body = JSON.stringify(opts.body);
  }
  const res = await fetch(base + path, init);
  const data = await res.json().catch(() => ({ error: '响应不是 JSON' }));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}
const api = (p, o) => req(CLIENT, p, o);
const cloud = (p, o) => req(CLOUD, p, o);

function toast(msg, kind = 'ok') {
  const el = document.createElement('div');
  el.className = `banner ${kind}`;
  el.textContent = msg;
  el.style.position = 'fixed';
  el.style.right = '20px';
  el.style.bottom = '20px';
  el.style.zIndex = 99;
  el.style.boxShadow = '0 4px 14px rgba(0,0,0,.08)';
  document.body.appendChild(el);
  setTimeout(() => el.remove(), 3200);
}

/* ---------------------------------------------------------- 导航 */
document.querySelectorAll('.nav').forEach((btn) => {
  btn.onclick = () => {
    document.querySelectorAll('.nav').forEach((b) => b.classList.remove('active'));
    document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
    btn.classList.add('active');
    $('view-' + btn.dataset.view).classList.add('active');
    if (btn.dataset.view === 'cloud') loadCloud();
    if (btn.dataset.view === 'ledger') loadLedger();
    if (btn.dataset.view === 'grant') loadGrants();
  };
});

/* ---------------------------------------------------------- 会话 */
async function loadSession() {
  const s = await api('/api/session');
  state.session = s;
  $('pill-client').className = 'pill on';
  $('pill-client').textContent = `客户端 5101 · 正常`;
  $('pill-cloud').className = 'pill on';
  $('pill-cloud').textContent = `云端 5100 · 正常`;

  $('meta').innerHTML = [
    `拥有者 ${esc(s.owner.slice(0, 12))}…`,
    `epoch ${s.epoch} / v${s.version}`,
    `root ${esc(String(s.root).slice(0, 14))}…`,
    `${s.documents.length} 篇文档`,
    `${s.cloud.chain_height} 个区块`,
  ].join('<br>');

  $('asuser').innerHTML = s.users
    .map((u) => `<option value="${esc(u.address)}">${esc(u.name || u.address.slice(0, 10))}</option>`)
    .join('');

  renderDocs();
  renderUsers();
  renderCloudStats(s.cloud);
}

/* ---------------------------------------------------------- 检索 */
async function doSearch() {
  const q = $('q').value.trim();
  if (!q) return;
  const out = $('search-out');
  out.innerHTML = '<div class="card"><div class="spinner">本地分词 → AI 扩展 → 生成陷门 → 云端匹配 → 三重验证 → 解密…</div></div>';
  try {
    const r = await api('/api/search', {
      body: { query: q, mode: $('mode').value, user: $('asuser').value, limit: 6 },
    });
    out.innerHTML = renderSearch(r);
    wireDetails();
  } catch (e) {
    out.innerHTML = `<div class="card"><div class="banner bad">检索失败：${esc(e.message)}</div></div>`;
  }
}

function renderSearch(r) {
  const v = r.verification;
  const chainOk = v.receipt && v.receipt.success && v.receipt.return !== false;
  const groups = r.groups.map((g) =>
    `<span class="chip">${esc(g.base)} → ${g.candidates.map(esc).join(' / ')}</span>`).join(' ');

  const docs = r.documents.length
    ? `<div class="res">${r.documents.map((d) => `
        <div class="doc"><h3>${esc(d.filename)}</h3><p>${esc(d.text.trim())}</p></div>`).join('')}</div>`
    : '<div class="empty">没有解密出内容</div>';

  const denied = r.denied.length
    ? `<div class="banner warn">命中但无解密权限 ${r.denied.length} 篇：
        ${r.denied.map((d) => esc(d.filename)).join('、')}　
        （云端有密文，但没有封给你的 DEK，所以打不开）</div>`
    : '';

  return `
  <div class="card">
    <div class="row between">
      <h2>「${esc(r.query)}」的检索结果</h2>
      <span class="hint">${r.total_ms} ms · ${r.hits} 篇命中 · 解密 ${r.documents.length} 篇</span>
    </div>
    <div class="row" style="margin-top:10px">${groups}</div>
    ${docs}
    ${denied}
    <div class="banner ${v.ok && chainOk ? 'ok' : 'bad'}">
      三重校验：${v.ok ? '通过' : '失败'} ·
      条目摘要与 Merkle 路径 ${v.entries_ok ? '自洽' : '异常'} ·
      完整性重算 ${v.completeness === 'passed' ? '一致' : v.completeness} ·
      链上回执 ${v.receipt ? (chainOk ? 'SearchVerified' : '被拒绝') : '无'}
      ${v.receipt ? `（区块 ${v.receipt.block_height}）` : ''}
    </div>
    <details>
      <summary>看这一轮发给云端的陷门（只有 tag，没有原词）</summary>
      <pre>${esc(JSON.stringify(r.trapdoor, null, 2))}</pre>
    </details>
    <details>
      <summary>看验证与耗时明细</summary>
      <pre>${esc(JSON.stringify({ verification: v, timing: r.timing }, null, 2))}</pre>
    </details>
  </div>`;
}

function wireDetails() {
  document.querySelectorAll('details').forEach((d) => {
    d.ontoggle = () => { if (d.open) d.scrollIntoView({ block: 'nearest' }); };
  });
}

/* ---------------------------------------------------------- 文档 */
function renderDocs() {
  const docs = state.session.documents;
  $('doc-list').innerHTML = docs.length ? docs.map((d) => `
    <div class="item">
      <div>
        <div class="name">${esc(d.filename)}</div>
        <div class="sub">${d.size} 字节 · ${d.terms} 个词条 ·
          <span class="tag">${esc(d.doc_id.slice(0, 10))}…</span></div>
      </div>
      <div class="acts">
        <button class="ghost tiny" data-edit="${d.doc_id}">编辑</button>
        <button class="ghost tiny danger" data-del="${d.doc_id}">删除</button>
      </div>
    </div>`).join('') : '<div class="empty">还没有文档</div>';

  document.querySelectorAll('[data-edit]').forEach((b) => {
    b.onclick = () => openEditor(b.dataset.edit);
  });
  document.querySelectorAll('[data-del]').forEach((b) => {
    b.onclick = () => removeDoc(b.dataset.del);
  });
}

async function openEditor(docId) {
  state.editing = docId || null;
  $('editor').classList.remove('hidden');
  $('editor-title').textContent = docId ? '编辑文档（会换代并重建索引）' : '新增文档';
  $('f-name').disabled = !!docId;
  if (docId) {
    const d = await api('/api/docs/' + docId);
    $('f-name').value = d.filename;
    $('f-text').value = d.text.trim();
  } else {
    $('f-name').value = '';
    $('f-text').value = '';
  }
  $('editor').scrollIntoView({ behavior: 'smooth', block: 'center' });
}

async function saveDoc() {
  const name = $('f-name').value.trim();
  const text = $('f-text').value.trim();
  if (!text) return toast('正文不能为空', 'bad');
  try {
    let out;
    if (state.editing) {
      out = await api('/api/docs/' + state.editing, { method: 'PUT', body: { text } });
    } else {
      if (!name) return toast('文件名不能为空', 'bad');
      out = await api('/api/docs', { body: { filename: name, text } });
    }
    state.session.documents = out.documents;
    $('editor').classList.add('hidden');
    renderDocs();
    const info = out.info || {};
    toast(`已保存 · epoch ${info.epoch} · 索引根 ${String(info.root).slice(0, 10)}…`);
    await loadSession();
    await loadCloud();
  } catch (e) {
    toast('保存失败：' + e.message, 'bad');
  }
}

async function removeDoc(docId) {
  if (!confirm('确认删除这篇文档？密文、DEK 与胶囊会一并移除，索引换代重建。')) return;
  try {
    const out = await api('/api/docs/' + docId, { method: 'DELETE' });
    state.session.documents = out.documents;
    renderDocs();
    toast(`已删除 · 换代至 epoch ${out.info.epoch}`);
    await loadSession();
  } catch (e) {
    toast('删除失败：' + e.message, 'bad');
  }
}

/* ---------------------------------------------------------- 授权 */
function renderUsers() {
  const users = state.session.users;
  const grants = {};
  (state.grants || []).forEach((g) => {
    grants[g.user] = (grants[g.user] || 0) + 1;
  });
  $('user-list').innerHTML = users.length ? users.map((u) => `
    <div class="item">
      <div>
        <div class="name">${esc(u.name || u.address.slice(0, 12))}</div>
        <div class="sub"><span class="tag">${esc(u.address.slice(0, 14))}…</span>
          · KEM 公钥 ${esc(String(u.kem_pub).slice(0, 10))}…</div>
      </div>
      <div class="acts">
        <button class="ghost tiny" data-grant="${u.address}">按文档授权</button>
        <button class="ghost tiny danger" data-revoke="${u.address}">撤销</button>
      </div>
    </div>`).join('') : '<div class="empty">还没有使用者</div>';

  document.querySelectorAll('[data-grant]').forEach((b) => {
    b.onclick = () => grantDialog(b.dataset.grant);
  });
  document.querySelectorAll('[data-revoke]').forEach((b) => {
    b.onclick = () => revokeUser(b.dataset.revoke);
  });
}

function grantDialog(address) {
  const docs = state.session.documents;
  const picked = prompt(
    `授权给 ${address.slice(0, 12)}…\n\n输入要授权的文档序号（逗号分隔），\n留空表示全部文档：\n\n` +
    docs.map((d, i) => `${i + 1}. ${d.filename}`).join('\n'), '');
  if (picked === null) return;
  let docIds = null;
  if (picked.trim()) {
    docIds = picked.split(',').map((x) => parseInt(x.trim(), 10) - 1)
      .filter((i) => i >= 0 && i < docs.length).map((i) => docs[i].doc_id);
    if (!docIds.length) return toast('没解析出有效序号', 'bad');
  }
  api('/api/grant', { body: { user: address, doc_ids: docIds } })
    .then((out) => {
      toast(`已封装 ${out.receipt.wrapped_docs} 篇（${out.receipt.scope}）`);
      return loadSession();
    })
    .then(loadGrants)
    .catch((e) => toast('授权失败：' + e.message, 'bad'));
}

async function revokeUser(address) {
  if (!confirm('撤销该用户的链上权限并删除其胶囊？（已下发的旧胶囊无法收回，只能靠换密钥补救）')) return;
  try {
    const out = await api('/api/revoke', { body: { user: address } });
    toast(`已撤销，移除胶囊 ${out.receipt.capsules_removed} 个`);
    await loadSession();
    await loadGrants();
  } catch (e) {
    toast('撤销失败：' + e.message, 'bad');
  }
}

async function loadGrants() {
  try {
    const g = await api('/api/grants');
    state.grants = g.items;
    renderUsers();
    $('grant-log').innerHTML = g.items.length ? g.items.map((x) => `
      <div class="item mono">
        <div>
          <div class="name">${esc(x.user.slice(0, 16))}…</div>
          <div class="sub">${x.doc_ids ? '指定文档 ' + esc(x.doc_ids) : '全部文档'} ·
            ${new Date(x.granted_at * 1000).toLocaleString()}
            ${x.revoked_at ? ' · 已撤销' : ''}</div>
        </div>
      </div>`).join('') : '<div class="empty">还没有授权记录</div>';
  } catch (e) { /* 未就绪时忽略 */ }
}

/* ---------------------------------------------------------- 云端视角 */
function renderCloudStats(c) {
  $('cloud-stats').innerHTML = `
    <div class="stat"><div class="k">密文文档</div><div class="v">${c.documents ?? 0}</div></div>
    <div class="stat"><div class="k">关键词条目（tag）</div><div class="v">${c.keyword_entries ?? 0}</div></div>
    <div class="stat"><div class="k">倒排明细行</div><div class="v">${c.postings ?? 0}</div></div>
    <div class="stat"><div class="k">DEK 胶囊</div><div class="v">${c.capsules ?? 0}</div></div>
    <div class="stat"><div class="k">索引体积</div><div class="v">${c.index_bytes ? kb(c.index_bytes.stored) : '—'}</div>
      <div class="k">未压缩 ${c.index_bytes ? kb(c.index_bytes.raw) : '—'}</div></div>
    <div class="stat"><div class="k">区块高度</div><div class="v">${c.chain_height ?? 0}</div></div>`;
}

async function loadCloud() {
  try {
    const s = await cloud('/api/summary');
    renderCloudStats({ ...s, chain_height: s.chain_height });
    const kw = await cloud('/api/keywords?limit=24');
    $('kw-list').innerHTML = kw.items.map((k) => `
      <div class="item" data-tag="${k.tag}">
        <div><span class="tag">${esc(k.tag)}</span>
          <div class="sub">df = ${k.df} · epoch ${k.epoch}</div></div>
        <div class="acts"><button class="ghost tiny">看明细</button></div>
      </div>`).join('') || '<div class="empty">云端还没有索引</div>';

    document.querySelectorAll('[data-tag]').forEach((el) => {
      el.onclick = () => showEntry(el.dataset.tag);
    });
  } catch (e) {
    $('kw-list').innerHTML = `<div class="banner bad">云端不可达：${esc(e.message)}</div>`;
  }
}

async function showEntry(tag) {
  try {
    const d = await cloud('/api/entry/' + tag);
    const names = {};
    state.session.documents.forEach((x) => { names[x.doc_id] = x.filename; });
    $('entry-detail').innerHTML = `<div class="banner ok" style="margin-top:12px">
      条目 <span class="tag">${esc(tag)}</span> 命中 ${d.docs.length} 篇：<br>
      ${d.docs.map((x) => `· <span class="tag">${esc(x.doc_id.slice(0, 12))}…</span>
        tf=${x.tf} ${esc(names[x.doc_id] || '（本地无此文档）')}`).join('<br>')}
      <br><span class="hint">云端只认得出 docId 假名，文件名这一步需要 K_docid，它没有。</span>
      </div>`;
  } catch (e) { toast(e.message, 'bad'); }
}

/* ---------------------------------------------------------- 账本 */
async function loadLedger() {
  try {
    const l = await cloud('/api/chain/ledger');
    $('chain-stats').innerHTML = `
      <div class="stat"><div class="k">区块高度</div><div class="v">${l.height}</div></div>
      <div class="stat"><div class="k">交易数</div><div class="v">${l.txs.length}</div></div>
      <div class="stat"><div class="k">共识难度</div><div class="v">${l.consensus.difficulty}</div></div>
      <div class="stat"><div class="k">链自检</div><div class="v" style="font-size:14px">
        ${l.verify.ok ? '完整' : '异常'}</div></div>`;
    $('tx-list').innerHTML = l.txs.map((t) => `
      <div class="item">
        <div><span class="tag">${esc(t.method)}</span>
          <div class="sub">区块 ${t.block_height} · ${esc((t.sender || '').slice(0, 14))}…
            · ${t.success ? '成功' : '失败：' + esc(t.error || '')}</div></div>
      </div>`).join('') || '<div class="empty">还没有交易</div>';
    loadAudit();
  } catch (e) {
    $('tx-list').innerHTML = `<div class="banner bad">${esc(e.message)}</div>`;
  }
}

async function loadAudit() {
  const kind = state.auditKind;
  try {
    const base = kind === 'cloud' ? CLOUD : CLIENT;
    const d = await req(base, `/api/audit?limit=60&role=${kind}`);
    const rows = d.cloud || d.client || d.items || [];
    $('audit-list').innerHTML = rows.map((a) => `
      <div class="item">
        <div><span class="tag">${esc(a.action)}</span>
          <div class="sub">${new Date(a.at * 1000).toLocaleString()} ·
            ${esc(a.actor || '—')} ${a.ok ? '' : '· 被拒绝'}
            ${a.target ? '· ' + esc(a.target.slice(0, 24)) : ''}</div></div>
      </div>`).join('') || '<div class="empty">没有记录</div>';
  } catch (e) { $('audit-list').innerHTML = `<div class="banner bad">${esc(e.message)}</div>`; }
}

document.querySelectorAll('[data-audit]').forEach((b) => {
  b.onclick = () => {
    document.querySelectorAll('[data-audit]').forEach((x) => x.classList.remove('active'));
    b.classList.add('active');
    state.auditKind = b.dataset.audit;
    loadAudit();
  };
});

/* ---------------------------------------------------------- 绑定 */
$('btn-search').onclick = doSearch;
$('q').addEventListener('keydown', (e) => { if (e.key === 'Enter') doSearch(); });
$('btn-new').onclick = () => openEditor(null);
$('btn-cancel').onclick = () => $('editor').classList.add('hidden');
$('btn-save').onclick = saveDoc;
$('btn-newuser').onclick = async () => {
  const name = prompt('新使用者名称', '受限用户-' + Math.floor(Math.random() * 90 + 10));
  if (!name) return;
  try {
    await api('/api/users', { body: { name } });
    toast('已创建使用者（需要授权后才能检索）');
    await loadSession();
    await loadGrants();
  } catch (e) { toast(e.message, 'bad'); }
};
$('btn-verify-chain').onclick = async () => {
  const v = await cloud('/api/chain/ledger');
  toast(v.verify.ok ? `链完整：高度 ${v.height}` : `链异常：${v.verify.reason}`,
    v.verify.ok ? 'ok' : 'bad');
};

loadSession().catch((e) => {
  $('pill-client').className = 'pill off';
  $('pill-client').textContent = '客户端未连接';
  $('meta').textContent = '初始化失败：' + e.message;
});
