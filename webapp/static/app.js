/* ============================================================================
 * CryptSearch 控制台前端
 *   结构：会话加载 → 各视图渲染 → 检索/入库两条「过程可视化」流水线
 *   代码面板展示的是 webapp/pipeline.py 用 inspect 抽出的真实源码
 * ========================================================================= */

const CLIENT = location.origin;
const CLOUD = `${location.protocol}//${location.hostname}:5100`;

const state = {
  session: null,
  flowSearch: null,
  flowIngest: null,
  mode: 'AND',
  auditKind: 'cloud',
  grants: [],
  grantTarget: null,
  confirmResolve: null,
  lastSearch: null,
};

const $ = (id) => document.getElementById(id);
const el = (sel, root = document) => root.querySelector(sel);
const els = (sel, root = document) => [...root.querySelectorAll(sel)];
const esc = (s) => String(s ?? '').replace(/[&<>"']/g,
  (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const nbsp = (s) => String(s ?? '').replace(/ /g, '&nbsp;');

/* ------------------------------------------------------------------ 请求 */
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

/* ------------------------------------------------------------------ 格式化 */
const fmtB = (n) => {
  if (n == null) return '—';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1048576).toFixed(2)} MB`;
};
const fmtMs = (n) => (n == null ? '—' : `${n >= 100 ? Math.round(n) : Number(n).toFixed(1)} ms`);
const short = (s, n = 8) => (s ? String(s).slice(0, n) : '');
const initials = (name, addr) => {
  const src = (name || addr || '?').replace(/[^0-9a-zA-Z\u4e00-\u9fa5]/g, '');
  return src.slice(0, 2).toUpperCase();
};

/* ------------------------------------------------------------------ Toast */
function toast(msg, kind = 'ok', sub = '') {
  const icon = { ok: 'i-check', bad: 'i-alert', warn: 'i-alert' }[kind] || 'i-check';
  const node = document.createElement('div');
  node.className = `toast ${kind}`;
  node.innerHTML = `<span class="tic"><svg class="ic"><use href="#${icon}"/></svg></span>
    <div class="tt"><strong>${esc(msg)}</strong>${sub ? `<span>${esc(sub)}</span>` : ''}</div>
    <i class="prog"></i>`;
  $('toasts').appendChild(node);
  setTimeout(() => {
    node.classList.add('out');
    setTimeout(() => node.remove(), 200);
  }, 3400);
}

/* ------------------------------------------------------------------ 模态 */
function openModal(id) {
  els('.modal').forEach((m) => m.classList.remove('show'));
  $(id).classList.add('show');
  $('modal-mask').classList.add('open');
}
function closeModal() {
  $('modal-mask').classList.remove('open');
  els('.modal').forEach((m) => m.classList.remove('show'));
}
$('modal-mask').addEventListener('mousedown', (e) => {
  if (e.target === $('modal-mask')) closeModal();
});
els('[data-close]').forEach((b) => { b.onclick = closeModal; });
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') closeModal();
});

function confirmDialog(title, text, okText = '确认') {
  $('confirm-title').textContent = title;
  $('confirm-text').textContent = text;
  $('btn-confirm-yes').textContent = okText;
  openModal('modal-confirm');
  return new Promise((resolve) => {
    state.confirmResolve = resolve;
  });
}
function settleConfirm(v) {
  const fn = state.confirmResolve;
  state.confirmResolve = null;
  closeModal();
  if (fn) fn(v);
}
$('btn-confirm-yes').onclick = () => settleConfirm(true);
$('btn-confirm-no').onclick = () => settleConfirm(false);

/* ================================================================== 代码高亮
 * 手写 Python 扫描器：不引外部库，保证离线可用；先产出 token 再按行重排，
 * 这样跨行三引号字符串也能正确切成多行。
 * ======================================================================== */
const PY_KW = new Set(('False None True and as assert async await break class continue def del ' +
  'elif else except finally for from global if import in is lambda nonlocal not or pass raise ' +
  'return try while with yield match case').split(' '));
const PY_BI = new Set(('len str int float bool bytes dict list set tuple print range sum min max ' +
  'sorted enumerate zip abs any all isinstance getattr setattr hasattr type super open round ' +
  'repr format hash iter next map filter divmod pow hex oct bin id vars dir').split(' '));

function tokenizePython(src) {
  const toks = [];
  const push = (cls, text) => { if (text) toks.push({ cls, text }); };
  let i = 0;
  while (i < src.length) {
    const c = src[i];

    if (c === '#') {
      let j = src.indexOf('\n', i);
      if (j < 0) j = src.length;
      push('t-com', src.slice(i, j));
      i = j;
      continue;
    }
    if (src.startsWith('"""', i) || src.startsWith("'''", i)) {
      const q = src.substr(i, 3);
      let j = i + 3;
      while (j < src.length && !src.startsWith(q, j)) {
        j += src[j] === '\\' ? 2 : 1;
      }
      j = Math.min(j + 3, src.length);
      push('t-str', src.slice(i, j));
      i = j;
      continue;
    }
    if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < src.length && src[j] !== c && src[j] !== '\n') {
        j += src[j] === '\\' ? 2 : 1;
      }
      j = Math.min(j + 1, src.length);
      push('t-str', src.slice(i, j));
      i = j;
      continue;
    }
    if (c === '@' && /[A-Za-z_]/.test(src[i + 1] || '')) {
      let j = i + 1;
      while (j < src.length && /[\w.]/.test(src[j])) j += 1;
      push('t-dec', src.slice(i, j));
      i = j;
      continue;
    }
    if (/[A-Za-z_]/.test(c)) {
      let j = i;
      while (j < src.length && /[A-Za-z0-9_]/.test(src[j])) j += 1;
      const w = src.slice(i, j);
      let p = i - 1;
      while (p >= 0 && (src[p] === ' ' || src[p] === '\t')) p -= 1;
      const attr = p >= 0 && src[p] === '.';
      let cls = '';
      if (!attr && PY_KW.has(w)) cls = 't-kw';
      else if (w === 'self' || w === 'cls') cls = 't-self';
      else if (!attr && PY_BI.has(w)) cls = 't-bi';
      else if (src[j] === '(') cls = 't-fn';
      push(cls, w);
      i = j;
      continue;
    }
    if (/[0-9]/.test(c)) {
      let j = i;
      while (j < src.length && /[0-9a-fA-FxXoObB._]/.test(src[j])) j += 1;
      push('t-num', src.slice(i, j));
      i = j;
      continue;
    }
    push('', c);
    i += 1;
  }
  return toks;
}

function highlightPy(src, startLine = 1) {
  const lines = [[]];
  for (const t of tokenizePython(src)) {
    const parts = t.text.split('\n');
    parts.forEach((p, idx) => {
      if (idx > 0) lines.push([]);
      if (p) lines[lines.length - 1].push({ cls: t.cls, text: p });
    });
  }
  return lines.map((segs, i) => {
    const html = segs.map((s) => (s.cls
      ? `<span class="${s.cls}">${esc(s.text)}</span>` : esc(s.text))).join('');
    return `<div class="cl"><span class="ln">${i + startLine}</span><span class="ct">${html || ' '}</span></div>`;
  }).join('');
}

/* ================================================================== 流水线 */
class Flow {
  constructor(cfg) {
    this.cfg = cfg;
    this.spec = null;
    this.selected = null;
    this.timers = [];
  }

  async load(flowName) {
    if (this.spec && this.spec.flow === flowName) return this.spec;
    this.spec = await api(`/api/pipeline?flow=${flowName}`);
    this.render();
    return this.spec;
  }

  get box() { return this.cfg.flowEl; }

  steps() { return this.spec ? this.spec.steps : []; }

  render() {
    const groups = [];
    const index = new Map();
    this.steps().forEach((s) => {
      if (!index.has(s.stage)) { index.set(s.stage, []); groups.push(s.stage); }
      index.get(s.stage).push(s);
    });

    this.box.innerHTML = groups.map((stage) => `
      <div class="stage" data-stage="${esc(stage)}">
        <div class="stage-h"><span>${esc(stage)}</span><span class="bar"></span>
          <span class="stage-ms" data-ms>—</span></div>
        <div class="steps">${index.get(stage).map((s) => `
          <button class="step" data-step="${esc(s.id)}">
            <span class="step-dot">${s.order}</span>
            <span class="step-body">
              <span class="step-title">${esc(s.title)}</span>
              <span class="step-sub">${esc(s.sub)}</span>
              <span class="step-out">产物 · ${esc(s.out)}</span>
            </span>
          </button>`).join('')}</div>
      </div>`).join('');

    els('.step', this.box).forEach((b) => {
      b.onclick = () => this.select(b.dataset.step);
    });

    this.cfg.tabBar.onclick = (e) => {
      const btn = e.target.closest('.rtab');
      if (btn) this.tab(btn.dataset.tab);
    };
  }

  tab(name) {
    els('.rtab', this.cfg.tabBar).forEach((b) => b.classList.toggle('is-active', b.dataset.tab === name));
    els('.pane', this.cfg.railEl).forEach((p) => p.classList.toggle('is-active', p.id === this.cfg.panes[name]));
  }

  select(id) {
    const step = this.steps().find((s) => s.id === id);
    if (!step) return;
    this.selected = id;
    els('.step', this.box).forEach((b) => b.classList.toggle('is-selected', b.dataset.step === id));
    this.cfg.codeTitle.textContent = `${step.title} · ${step.symbol}`;
    this.cfg.codeMeta.textContent = `${step.file}:${step.line} · ${step.lines} 行`
      + (step.truncated ? '（已截断）' : '');
    this.cfg.codeBody.innerHTML = `<code>${highlightPy(step.code, step.line)}</code>`;
    this.cfg.codeBody.scrollTop = 0;
    this.tab('code');
  }

  reset() {
    this.stop();
    els('.step', this.box).forEach((b) => {
      b.classList.remove('is-done', 'is-fail', 'is-running');
      const dot = el('.step-dot', b);
      dot.textContent = this.steps().find((s) => s.id === b.dataset.step)?.order ?? dot.textContent;
    });
    els('.stage', this.box).forEach((s) => {
      s.classList.remove('is-done', 'is-fail', 'is-running');
      el('.step-dot', s).textContent = '';
      el('[data-ms]', s).textContent = '—';
    });
  }

  stop() {
    this.timers.forEach((t) => clearTimeout(t));
    this.timers = [];
  }

  /* 按真实耗时回放：耗时按「阶段」归集（后端只披露阶段级数字），
     阶段内各步骤均分该阶段的播放时长。 */
  async run(phaseMs = {}, fails = new Set(), skipped = new Set()) {
    if (!this.spec) return;
    this.reset();
    const steps = this.steps();
    let delay = 0;
    let prevStage = null;

    steps.forEach((s) => {
      if (s.stage !== prevStage) { delay += 130; prevStage = s.stage; }
      delay += 95;
      this.timers.push(setTimeout(() => {
        const node = el(`.step[data-step="${s.id}"]`, this.box);
        if (!node) return;
        if (skipped.has(s.id)) {
          el('.step-dot', node).textContent = '–';
          return;
        }
        node.classList.add('is-running');
        this.timers.push(setTimeout(() => {
          node.classList.remove('is-running');
          if (fails.has(s.id)) {
            node.classList.add('is-fail');
            el('.step-dot', node).innerHTML = '<svg class="ic" style="width:10px;height:10px"><use href="#i-x"/></svg>';
          } else {
            node.classList.add('is-done');
            el('.step-dot', node).innerHTML = '<svg class="ic" style="width:11px;height:11px;stroke-width:2.6"><use href="#i-check"/></svg>';
          }
        }, 150));
      }, delay));
    });

    els('.stage', this.box).forEach((node) => {
      const stage = node.dataset.stage;
      const ms = phaseMs[stage];
      this.timers.push(setTimeout(() => {
        node.classList.add('is-done');
        el('[data-ms]', node).textContent = ms == null ? '完成' : fmtMs(ms);
      }, delay + 40));
    });
  }
}

const flowSearch = new Flow({
  flowEl: el('#pane-flow .flow'),
  railEl: $('rail-search'),
  panes: { flow: 'pane-flow', code: 'pane-code' },
  tabBar: $('rail-tabs'),
  codeTitle: $('code-title'),
  codeMeta: $('code-meta'),
  codeBody: $('code-body'),
});

const flowIngest = new Flow({
  flowEl: el('#pane-ingest-flow .flow'),
  railEl: $('rail-ingest'),
  panes: { flow: 'pane-ingest-flow', code: 'pane-ingest-code' },
  tabBar: $('rail-ingest-tabs'),
  codeTitle: $('code2-title'),
  codeMeta: $('code2-meta'),
  codeBody: $('code2-body'),
});

$('btn-copy-code').onclick = () => copyCode(flowSearch);
$('btn-copy-code2').onclick = () => copyCode(flowIngest);

function copyCode(flow) {
  const step = flow.steps().find((s) => s.id === flow.selected);
  if (!step) return toast('先选一个步骤', 'warn');
  const text = step.code;
  if (navigator.clipboard?.writeText) {
    navigator.clipboard.writeText(text).then(() => toast('代码已复制', 'ok', step.file));
  } else {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
    toast('代码已复制', 'ok', step.file);
  }
}

/* ================================================================== 导航 */
const VIEWS = {
  search: { title: '检索', sub: '查询词在本地完成分词与扩展，云端按 HMAC 标签匹配密文' },
  docs: { title: '文档管理', sub: '明文留在客户端，云端只收密文；每次变更都会换代重建索引' },
  grant: { title: '授权', sub: '按文档封装 DEK，实现细粒度可控解密' },
  cloud: { title: '云端视角', sub: '直接查看云端进程持有的数据，验证它确实看不到明文' },
  ledger: { title: '账本与审计', sub: '链上交易与两侧审计日志' },
  db: { title: '数据库', sub: '两个 SQLite 文件就是全部数据：表、行数、位置与快照' },
};

els('.nav-item').forEach((btn) => {
  btn.onclick = () => {
    const view = btn.dataset.view;
    els('.nav-item').forEach((b) => b.classList.toggle('is-active', b === btn));
    els('.view').forEach((v) => v.classList.toggle('is-active', v.id === `view-${view}`));
    $('page-title').textContent = VIEWS[view].title;
    $('page-sub').textContent = VIEWS[view].sub;
    if (view === 'cloud') loadCloud();
    if (view === 'ledger') loadLedger();
    if (view === 'grant') loadGrants();
    if (view === 'db') loadDatabase();
    if (view === 'search') $('q').focus();
  };
});

/* ================================================================== 数据库 */
const ROLE_LABEL = { cloud: '云端库（只存密文）', client: '客户端库（含明文与密钥）' };

function dbTableCard(db) {
  if (db.error) {
    return `<div class="card-sub"><h3>${esc(ROLE_LABEL[db.role] || db.role)}</h3>
      <p class="muted">读取失败：${esc(db.error)}</p></div>`;
  }
  const rows = db.tables.map((t) => `
    <tr>
      <td><span class="tag">${esc(t.name)}</span></td>
      <td class="num">${t.rows.toLocaleString()}</td>
      <td class="muted mono">${esc((t.columns || []).join(', '))}</td>
    </tr>`).join('');
  return `
    <div class="card-sub">
      <h3>${esc(ROLE_LABEL[db.role] || db.role)}
        <span class="muted" style="font-weight:400;font-size:12px">${db.tables.length} 张表 ·
        ${fmtB(db.bytes)}${db.wal_bytes ? ` + WAL ${fmtB(db.wal_bytes)}` : ''}</span></h3>
      <p class="muted mono" style="font-size:12px;margin:-2px 0 10px">${esc(db.path)}</p>
      <div class="table-wrap">
        <table class="table">
          <thead><tr><th>表</th><th class="num">行数</th><th>列</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </div>`;
}

async function loadDatabase() {
  try {
    const d = await api('/api/db/inspect');
    const total = d.databases.reduce((n, db) => n + (db.tables || []).length, 0);
    const bytes = d.databases.reduce((n, db) => n + (db.bytes || 0), 0);
    $('db-stats').innerHTML = `
      <div class="stat"><div class="k"><svg class="ic"><use href="#i-db"/></svg>数据目录</div>
        <div class="v" style="font-size:13px">${esc(d.data_dir.split(/[\\/]/).slice(-2).join('/'))}</div>
        <div class="s mono">${esc(d.data_dir)}</div></div>
      <div class="stat"><div class="k"><svg class="ic"><use href="#i-layers"/></svg>表总数</div>
        <div class="v">${total}</div><div class="s">两侧合计</div></div>
      <div class="stat"><div class="k"><svg class="ic"><use href="#i-box"/></svg>占用</div>
        <div class="v">${fmtB(bytes)}</div><div class="s">不含 WAL</div></div>
      <div class="stat"><div class="k"><svg class="ic"><use href="#i-save"/></svg>快照</div>
        <div class="v">${d.snapshots.length}</div><div class="s">保留上限 ${d.keep} 份</div></div>`;
    $('db-tables').innerHTML = d.databases.map(dbTableCard).join('');
    $('db-summary').textContent =
      `两个 SQLite 文件就是全部数据 · 服务关掉也不会丢 · 最近快照 ${d.snapshots[0]?.at || '暂无'}`;

    $('snap-summary').textContent = d.snapshots.length
      ? `共 ${d.snapshots.length} 份 · 启动时若超过 24 小时会自动再做一份`
      : '还没有快照，点右上角「立即备份」';
    $('pill-backup-dir').textContent = 'backups/';
    $('snap-list').innerHTML = d.snapshots.length
      ? d.snapshots.slice().reverse().map((s) => `
        <tr><td class="mono">${esc(s.name)}</td>
          <td class="num">${fmtB(s.bytes)}</td>
          <td class="muted">${esc(s.at)}</td></tr>`).join('')
      : '<tr><td colspan="3" class="empty-row">暂无快照</td></tr>';
  } catch (e) {
    $('db-tables').innerHTML = `<div class="card-sub"><p class="muted">${esc(e.message)}</p></div>`;
    toast('读取数据库失败', 'bad', e.message);
  }
}

$('btn-db-refresh').onclick = () => loadDatabase();
$('btn-db-backup').onclick = async () => {
  const btn = $('btn-db-backup');
  btn.disabled = true;
  try {
    const r = await api('/api/db/backup', { method: 'POST' });
    toast('已备份', 'ok', `${r.file} · ${fmtB(r.bytes)}`);
    loadDatabase();
  } catch (e) {
    toast('备份失败', 'bad', e.message);
  } finally {
    btn.disabled = false;
  }
};


async function loadSession() {
  const s = await api('/api/session');
  state.session = s;

  $('pill-client').className = 'pill on';
  $('pill-client').innerHTML = '<i class="dot"></i>客户端 5101';
  $('pill-cloud').className = 'pill on';
  $('pill-cloud').innerHTML = '<i class="dot"></i>云端 5100';

  $('meta').innerHTML = `<div class="side-card-h"><span class="pulse"></span>运行状态</div>
    <dl class="side-card-b">
      <dt>拥有者</dt><dd title="${esc(s.owner)}">${esc(short(s.owner, 6))}…${esc(String(s.owner).slice(-4))}</dd>
      <dt>索引代次</dt><dd>epoch ${s.epoch} · v${s.version}</dd>
      <dt>索引根</dt><dd title="${esc(s.root)}">${esc(short(s.root, 10))}…</dd>
      <dt>文档 / 区块</dt><dd>${s.documents.length} 篇 · ${s.cloud.chain_height}</dd>
    </dl>`;

  $('badge-docs').textContent = s.documents.length;
  $('badge-users').textContent = s.users.length;

  const prev = $('asuser').value;
  $('asuser').innerHTML = s.users
    .map((u) => `<option value="${esc(u.address)}">${esc(u.name || short(u.address, 10))}</option>`)
    .join('');
  if (prev && s.users.some((u) => u.address === prev)) $('asuser').value = prev;

  renderDocs();
  renderUsers();
  renderCloudStats(s.cloud);
}

/* ================================================================== 检索 */
els('#mode .seg').forEach((b) => {
  b.onclick = () => {
    state.mode = b.dataset.mode;
    els('#mode .seg').forEach((x) => x.classList.toggle('is-active', x === b));
  };
});

const QUICK = ['糖尿病', '视网膜病变', '反洗钱', '逾期', '欺诈交易', '血压'];
$('quick').innerHTML = QUICK.map((q) => `<button data-q="${esc(q)}">${esc(q)}</button>`).join('');
els('#quick button').forEach((b) => {
  b.onclick = () => { $('q').value = b.dataset.q; doSearch(); };
});

$('use-ai').onchange = () => { $('strategy').disabled = !$('use-ai').checked; };

async function doSearch() {
  if ($('btn-search').disabled) return;
  const q = $('q').value.trim();
  if (!q) return $('q').focus();
  $('btn-search').disabled = true;

  $('search-out').innerHTML = `<div class="card"><div class="empty-state">
    <div class="skel" style="width:120px;height:10px;margin:0 auto"></div>
    <h3 style="color:var(--muted);font-weight:500;margin-top:14px">正在执行检索链路…</h3>
    <p>本地分词 → 扩展 → 陷门 → 云端匹配 → 校验 → 排序 → 解密</p></div></div>`;
  flowSearch.reset();
  flowSearch.tab('flow');

  try {
    await flowSearch.load('search');
    const strategy = $('strategy').value;
    const r = await api('/api/search', {
      body: { query: q, mode: state.mode, user: $('asuser').value, expansion: $('use-ai').checked,
              budget: ({'2': 2, '2raw': 2, '4': 4})[strategy] ?? null,
              rerank: ['2', '4', 'all'].includes(strategy), limit: 6 },
    });
    state.lastSearch = { q, r };
    $('search-out').innerHTML = renderSearch(r);
    wireFolds();

    const t = r.timing || {};
    flowSearch.run({
      客户端: t.trapdoor_ms,
      云端: t.cloud_ms,
      验证: t.verify_ms + (t.rank_ms || 0),
      解密: t.decrypt_ms,
    }, searchFails(r), new Set([
      ...(!r.expansion ? ['expand'] : []),
      ...(!r.selection?.reranked ? ['rank'] : []),
      ...(!r.verification?.ok || !r.hits ? ['kem', 'decrypt'] : (!r.documents.length ? ['decrypt'] : [])),
    ]));
    $('rail-sub').textContent = `「${q}」共 ${fmtMs(t.total_ms)}`;
    $('rail-foot').innerHTML = `陷门 ${fmtMs(t.trapdoor_ms)} · 云端 ${fmtMs(t.cloud_ms)} · `
      + `验证 ${fmtMs(t.verify_ms)} · 排序 ${fmtMs(t.rank_ms || 0)} · 解密 ${fmtMs(t.decrypt_ms)}　`
      + '<span style="color:var(--brand)">点任一步骤看源码</span>';

    const want = QS.get('step');
    flowSearch.select(want || (r.documents.length ? 'tokenize' : 'match'));
    flowSearch.tab(want ? 'code' : 'flow');
  } catch (e) {
    $('search-out').innerHTML = `<div class="card"><div class="notice bad" style="margin:14px">
      <svg class="ic"><use href="#i-alert"/></svg>
      <div><b>检索失败</b><br>${esc(e.message)}</div></div></div>`;
    toast('检索失败', 'bad', e.message);
  } finally {
    $('btn-search').disabled = false;
  }
}

function contractAccepted(receipt) {
  return receipt?.success === true && receipt.return === true;
}

function searchFails(r) {
  const bad = new Set();
  const v = r.verification || {};
  if (v.entries_ok === false) bad.add('entries');
  if (v.completeness !== 'passed') bad.add('recompute');
  const receipt = v.receipt;
  if (!contractAccepted(receipt)) bad.add('onchain');
  if (!v.ok && !bad.size) bad.add('entries');
  return bad;
}

function snippet(text, query) {
  const t = String(text || '').replace(/\s+/g, ' ').trim();
  if (!query) return esc(t.slice(0, 220));
  const at = t.indexOf(query);
  const start = at > 60 ? at - 40 : 0;
  const body = t.slice(start, start + 240);
  const safe = esc(body);
  const needle = esc(query);
  return (start > 0 ? '…' : '')
    + safe.split(needle).join(`<mark>${needle}</mark>`)
    + (start + 240 < t.length ? '…' : '');
}

function renderSearch(r) {
  const v = r.verification || {};
  const receipt = v.receipt;
  const chainOk = contractAccepted(receipt);

  const groups = (r.groups || []).map((g) => {
    const all = g.candidates || [];
    const shown = all.slice(0, 4).map(esc).join(' / ');
    const more = all.length > 4 ? ` +${all.length - 4}` : '';
    return `<span class="group-chip">
      <b>${esc(g.base)}</b><i>→</i>
      <span class="terms">${shown}${more}</span>
    </span>`;
  }).join('');

  const docs = r.documents.length
    ? `<div class="doc-grid">${r.documents.map((d) => `
        <div class="doc-card">
          <h4><svg class="ic"><use href="#i-file"/></svg>${esc(d.filename)}</h4>
          ${d.match ? `<div class="rank-note">${d.match.original_rank ? '原词命中' : '扩展命中'} · ${d.match.terms.map(esc).join('、')}</div>` : ''}
          <div class="snip">${snippet(d.text, r.query)}</div>
          <div class="meta">${d.doc_id}</div>
        </div>`).join('')}</div>`
    : `<div class="empty-row">没有解密出内容</div>`;

  const denied = r.denied.length
    ? `<div class="notice warn"><svg class="ic"><use href="#i-lock"/></svg>
        <div><b>命中但无解密权限 ${r.denied.length} 篇</b>：${r.denied.map((d) => esc(d.filename)).join('、')}<br>
        云端有密文，但没有封给你的 DEK，所以打不开。</div></div>`
    : '';

  const okIcon = (ok) => `<span class="vic"><svg class="ic"><use href="#${ok ? 'i-check' : 'i-x'}"/></svg></span>`;
  const entryOk = v.entries_ok !== false;
  const compOk = v.completeness === 'passed';

  return `
  <div class="card">
    <div class="result-head">
      <div class="result-title">
        <h2>检索结果</h2>
        <span class="q">${esc(r.query)}</span>
        <span class="badge plain">组间 ${esc(r.trapdoor?.mode || state.mode)}</span>
      </div>
      <div class="metrics">
        <div class="metric"><span class="n">${r.hits}</span><span class="l">命中</span></div>
        <div class="metric"><span class="n">${r.documents.length}</span><span class="l">已解密</span></div>
        <div class="metric"><span class="n">${r.denied.length}</span><span class="l">被拒</span></div>
        <div class="metric"><span class="n">${Math.round(r.total_ms ?? (r.timing || {}).total_ms ?? 0)}</span><span class="l">毫秒</span></div>
      </div>
    </div>

    ${groups ? `<div class="groups">${groups}</div>` : ''}
    <div class="evidence">
      <strong>${r.expansion ? 'AI 扩展' : '仅原词'}</strong>
      <span>${r.trapdoor?.tags?.length ?? 0} 个查询标签</span>
      ${r.selection?.budget != null ? '<span>比完整扩展少发 '+(r.selection.available-r.selection.sent)+' 个标签</span>' : ''}
      ${r.selection?.reranked ? '<span>客户端融合排序</span>' : ''}
      <span>${r.documents.reduce((n,d)=>n+(d.cipher_bytes||0),0)} B 已解密文件的密文</span>
      <span>${v.ok ? '验证通过' : '验证未通过，已停止解密'}</span>
    </div>
    ${r.hits > 6 && v.ok ? '<div class="evidence">本次只尝试解密前 6 篇命中。</div>' : ''}
    ${!v.ok ? '<div class="notice bad">'+esc((v.reasons||[]).join('，'))+'</div>' : ''}
    ${docs}
    ${denied}

    <div class="verify">
      <div class="vitem ${entryOk ? 'ok' : 'bad'}">${okIcon(entryOk)}
        <div><div class="vt">条目摘要</div><div class="vs">Merkle 路径与列表哈希${entryOk ? '自洽' : '不一致'}</div></div></div>
      <div class="vitem ${compOk ? 'ok' : 'bad'}">${okIcon(compOk)}
        <div><div class="vt">完整性重算</div><div class="vs">${compOk ? '本地重算命中集与云端一致' : '云端返回与重算不符'}</div></div></div>
      <div class="vitem ${chainOk ? 'ok' : 'bad'}">${okIcon(!!chainOk)}
        <div><div class="vt">智能合约回执（本地模拟链）</div><div class="vs">${receipt
          ? (chainOk ? `${v.onchain_mode === 'proof' ? '承诺证明通过' : '结果校验通过'} · 区块 ${esc(String(receipt.block_height))}` : '交易失败或合约未确认通过')
          : '缺少合约回执'}</div></div></div>
    </div>

    <details class="fold">
      <summary>候选词来源与权重（本地计算）</summary>
      ${r.selection?.reranked ? '<div class="trace-list">已验证的匹配集合在客户端按原词和扩展词分别排名，再合并排名。排序不改变本轮已验证的命中数。</div>' : ''}
      <div class="trace-list">${(r.plan || []).map(c => `<div><b>${esc(c.term)}</b>　${esc(c.weight)}　${esc(c.sources.map(x => ({query:'原词', dictionary:'领域词典', embedding:'语料共现'}[x] || x)).join('、'))}</div>`).join('')}</div>
    </details>
    <details class="fold">
      <summary>云端返回的密文（已解密文件的长度与 SHA-256）</summary>
      <div class="trace-list">${r.documents.map(d => `<div>${esc(d.filename)}　${esc(d.cipher_bytes)} B<br><code>${esc(d.cipher_sha256)}</code></div>`).join('') || '暂无已解密文件'}</div>
    </details>
    <details class="fold">
      <summary>本轮陷门字段（含标签，不含原词）</summary>
      <pre class="json">${esc(JSON.stringify(r.trapdoor, null, 2))}</pre>
    </details>
    <details class="fold">
      <summary>验证细节与耗时分解</summary>
      <pre class="json">${esc(JSON.stringify({ verification: v, timing: r.timing }, null, 2))}</pre>
    </details>
  </div>`;
}

function wireFolds() {
  els('details.fold').forEach((d) => {
    d.ontoggle = () => { if (d.open) d.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); };
  });
}

$('btn-search').onclick = doSearch;
$('q').addEventListener('keydown', (e) => { if (e.key === 'Enter') doSearch(); });

/* ================================================================== 文档 */
function renderDocs() {
  const docs = state.session?.documents || [];
  $('doc-list').innerHTML = docs.length ? docs.map((d) => `
    <tr>
      <td class="fname">${esc(d.filename)}</td>
      <td><span class="tag">${esc(short(d.doc_id, 10))}</span></td>
      <td class="num">${d.terms}</td>
      <td class="num">${fmtB(d.size)}</td>
      <td class="act">
        <button class="btn btn-ghost btn-xs" data-edit="${esc(d.doc_id)}">
          <svg class="ic" style="width:12px;height:12px"><use href="#i-edit"/></svg>编辑</button>
        <button class="btn btn-ghost btn-xs" data-del="${esc(d.doc_id)}" style="color:var(--bad)">
          <svg class="ic" style="width:12px;height:12px"><use href="#i-trash"/></svg>删除</button>
      </td>
    </tr>`).join('') : '<tr><td colspan="5" class="empty-row">还没有文档</td></tr>';

  els('[data-edit]').forEach((b) => { b.onclick = () => openEditor(b.dataset.edit); });
  els('[data-del]').forEach((b) => { b.onclick = () => removeDoc(b.dataset.del); });
}

async function openEditor(docId) {
  state.editing = docId || null;
  $('doc-modal-title').textContent = docId ? '编辑文档' : '新增文档';
  $('f-name').disabled = !!docId;
  if (docId) {
    const d = await api('/api/docs/' + docId);
    $('f-name').value = d.filename;
    $('f-text').value = (d.text || '').trim();
  } else {
    $('f-name').value = '';
    $('f-text').value = '';
  }
  openModal('modal-doc');
  setTimeout(() => (docId ? $('f-text') : $('f-name')).focus(), 60);
}

async function saveDoc() {
  const name = $('f-name').value.trim();
  const text = $('f-text').value.trim();
  if (!text) return toast('正文不能为空', 'bad');
  if (!state.editing && !name) return toast('文件名不能为空', 'bad');

  $('btn-save').disabled = true;
  $('btn-save').textContent = '加密中…';
  try {
    const out = state.editing
      ? await api('/api/docs/' + state.editing, { method: 'PUT', body: { text } })
      : await api('/api/docs', { body: { filename: name, text } });

    state.session.documents = out.documents;
    closeModal();
    renderDocs();
    await loadSession();
    await loadCloud();

    // 入库链路可视化
    els('.nav-item').find((b) => b.dataset.view === 'docs').click();
    await flowIngest.load('ingest');
    flowIngest.tab('flow');
    flowIngest.run({});
    const info = out.info || {};
    $('rail-ingest-sub').textContent = `最近一次：${state.editing ? '更新' : '新增'}完成`;
    $('ingest-foot').innerHTML = `已完成 7 步 · epoch ${info.epoch ?? '—'} · `
      + `索引根 ${esc(short(info.root, 10))}…　<span style="color:var(--brand)">点步骤看源码</span>`;
    toast(state.editing ? '文档已更新' : '文档已加密入库', 'ok',
      `epoch ${info.epoch ?? '—'} · 索引已重建并上链`);
  } catch (e) {
    toast('保存失败', 'bad', e.message);
  } finally {
    $('btn-save').disabled = false;
    $('btn-save').textContent = '加密并上链';
  }
}

async function removeDoc(docId) {
  const doc = (state.session?.documents || []).find((d) => d.doc_id === docId);
  const ok = await confirmDialog('删除这篇文档？',
    `${doc ? doc.filename : docId}\n密文、DEK 与胶囊会一并移除，索引换代重建，旧陷门立即失效。`, '删除');
  if (!ok) return;
  try {
    const out = await api('/api/docs/' + docId, { method: 'DELETE' });
    state.session.documents = out.documents;
    renderDocs();
    await loadSession();
    await loadCloud();
    toast('已删除', 'ok', `换代至 epoch ${out.info?.epoch ?? '—'}`);
  } catch (e) {
    toast('删除失败', 'bad', e.message);
  }
}

$('btn-new').onclick = () => openEditor(null);
$('btn-save').onclick = saveDoc;

/* ================================================================== 授权 */
function grantDocs(g) {
  if (!g.doc_ids) return null;                       // null = 全部文档
  try { return JSON.parse(g.doc_ids); } catch { return String(g.doc_ids).split(',').filter(Boolean); }
}

function renderUsers() {
  const users = state.session?.users || [];
  const counts = {};
  (state.grants || []).forEach((g) => {
    if (g.revoked_at) return;
    const ids = grantDocs(g);
    counts[g.user] = (counts[g.user] || 0) + (ids ? ids.length : (state.session?.documents || []).length);
  });

  $('user-list').innerHTML = users.length ? users.map((u) => `
    <div class="user-card">
      <div class="avatar">${esc(initials(u.name, u.address))}</div>
      <div class="user-info">
        <div class="nm">${esc(u.name || short(u.address, 10))}
          ${counts[u.address] ? `<span class="badge ok">已授权 ${counts[u.address]} 篇</span>` : '<span class="badge plain">未授权</span>'}
        </div>
        <div class="ad" title="${esc(u.kem_pub || '')}">${esc(short(u.address, 14))}… · KEM ${esc(short(u.kem_pub, 10))}…</div>
        <div class="user-acts">
          <button class="btn btn-secondary btn-xs" data-grant="${esc(u.address)}">按文档授权</button>
          <button class="btn btn-ghost btn-xs" data-revoke="${esc(u.address)}" style="color:var(--bad)">撤销</button>
        </div>
      </div>
    </div>`).join('') : '<div class="empty-row">还没有使用者，先新建一个</div>';

  els('[data-grant]').forEach((b) => { b.onclick = () => grantDialog(b.dataset.grant); });
  els('[data-revoke]').forEach((b) => { b.onclick = () => revokeUser(b.dataset.revoke); });
}

function grantDialog(address) {
  state.grantTarget = address;
  const docs = state.session?.documents || [];
  const user = (state.session?.users || []).find((u) => u.address === address);
  $('grant-modal-title').textContent = `授权给 ${user?.name || short(address, 12)}`;
  $('grant-list').innerHTML = docs.map((d) => `
    <label class="grant-row">
      <input type="checkbox" value="${esc(d.doc_id)}">
      <span class="fn">${esc(d.filename)}</span>
      <span class="sz">${fmtB(d.size)}</span>
    </label>`).join('') || '<div class="empty-row">还没有文档</div>';
  $('grant-filter').value = '';
  updateGrantCount();
  els('#grant-list input').forEach((i) => { i.onchange = updateGrantCount; });
  openModal('modal-grant');
}

function visibleGrants() {
  const kw = $('grant-filter').value.trim();
  return els('#grant-list .grant-row').filter((r) => !kw || r.textContent.includes(kw));
}
function updateGrantCount() {
  const n = els('#grant-list input:checked').length;
  $('grant-count').textContent = `已选 ${n} 篇`;
}
$('grant-filter').oninput = () => {
  const kw = $('grant-filter').value.trim();
  els('#grant-list .grant-row').forEach((r) => {
    r.style.display = !kw || r.textContent.includes(kw) ? '' : 'none';
  });
};
$('btn-grant-all').onclick = () => {
  visibleGrants().forEach((r) => { el('input', r).checked = true; });
  updateGrantCount();
};
$('btn-grant-none').onclick = () => {
  els('#grant-list input').forEach((i) => { i.checked = false; });
  updateGrantCount();
};

$('btn-grant-ok').onclick = async () => {
  const docIds = els('#grant-list input:checked').map((i) => i.value);
  if (!docIds.length) return toast('至少要选一篇文档', 'warn');
  const btn = $('btn-grant-ok');
  btn.disabled = true;
  btn.textContent = '封装中…';
  try {
    const out = await api('/api/grant', { body: { user: state.grantTarget, doc_ids: docIds } });
    closeModal();
    toast('授权完成', 'ok', `已封装 ${out.receipt?.wrapped_docs ?? docIds.length} 篇文档的 DEK`);
    await loadSession();
    await loadGrants();
  } catch (e) {
    toast('授权失败', 'bad', e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = '授权';
  }
};

async function revokeUser(address) {
  const user = (state.session?.users || []).find((u) => u.address === address);
  const ok = await confirmDialog('撤销该用户的权限？',
    `${user?.name || short(address, 12)}\n链上权限与其胶囊会被删除。已下发的旧胶囊无法收回，只能靠换 DEK 补救。`, '撤销');
  if (!ok) return;
  try {
    const out = await api('/api/revoke', { body: { user: address } });
    toast('已撤销', 'ok', `移除胶囊 ${out.receipt?.capsules_removed ?? 0} 个`);
    await loadSession();
    await loadGrants();
  } catch (e) {
    toast('撤销失败', 'bad', e.message);
  }
}

async function loadGrants() {
  try {
    const g = await api('/api/grants');
    state.grants = g.items || [];
    renderUsers();
    $('grant-log').innerHTML = state.grants.length ? state.grants.map((x) => {
      const ids = grantDocs(x);
      const scope = ids
        ? `<span class="badge brand">${ids.length} 篇</span>
           <span class="tag">${esc(short(ids[0], 10))}…</span>`
        : '<span class="badge plain">全部文档</span>';
      return `
      <tr>
        <td><span class="tag">${esc(short(x.user, 14))}</span></td>
        <td>${scope}</td>
        <td class="muted">${new Date(x.granted_at * 1000).toLocaleString()}</td>
        <td>${x.revoked_at
          ? '<span class="badge bad">已撤销</span>'
          : '<span class="badge ok">生效中</span>'}</td>
      </tr>`;
    }).join('') : '<tr><td colspan="4" class="empty-row">还没有授权记录</td></tr>';
  } catch (e) { /* 服务未就绪时忽略 */ }
}

$('btn-newuser').onclick = () => {
  $('user-name').value = `受限用户-${Math.floor(Math.random() * 90 + 10)}`;
  openModal('modal-user');
  setTimeout(() => $('user-name').select(), 60);
};

$('btn-create-user').onclick = async () => {
  const name = $('user-name').value.trim();
  if (!name) return toast('名称不能为空', 'bad');
  const btn = $('btn-create-user');
  btn.disabled = true;
  try {
    await api('/api/users', { body: { name } });
    closeModal();
    toast('已创建使用者', 'ok', '需要授权后才能解密文档');
    await loadSession();
    await loadGrants();
  } catch (e) {
    toast('创建失败', 'bad', e.message);
  } finally {
    btn.disabled = false;
  }
};

/* ================================================================== 云端 */
function renderCloudStats(c) {
  const ib = c.index_bytes || {};
  const ratio = ib.raw ? ((1 - ib.stored / ib.raw) * 100).toFixed(1) : null;
  $('cloud-stats').innerHTML = `
    <div class="stat"><div class="k"><svg class="ic"><use href="#i-box"/></svg>密文文档</div>
      <div class="v">${c.documents ?? 0}</div></div>
    <div class="stat"><div class="k"><svg class="ic"><use href="#i-key"/></svg>关键词条目</div>
      <div class="v">${c.keyword_entries ?? 0}</div></div>
    <div class="stat"><div class="k"><svg class="ic"><use href="#i-layers"/></svg>倒排明细行</div>
      <div class="v">${c.postings ?? 0}</div></div>
    <div class="stat"><div class="k"><svg class="ic"><use href="#i-lock"/></svg>DEK 胶囊</div>
      <div class="v">${c.capsules ?? 0}</div></div>
    <div class="stat"><div class="k"><svg class="ic"><use href="#i-file"/></svg>索引落盘</div>
      <div class="v">${ib.stored ? (ib.stored / 1024).toFixed(1) : '—'}<small>KB</small></div>
      <div class="s">未压缩 ${ib.raw ? (ib.raw / 1024).toFixed(1) + ' KB' : '—'}${ratio ? ` · 降 ${ratio}%` : ''}</div></div>
    <div class="stat"><div class="k"><svg class="ic"><use href="#i-chain"/></svg>区块高度</div>
      <div class="v">${c.chain_height ?? 0}</div></div>`;
}

async function loadCloud() {
  try {
    const s = await cloud('/api/summary');
    renderCloudStats(s);
    const kw = await cloud('/api/keywords?limit=24');
    const items = (kw.items || []).slice(0, 10);
    $('kw-summary').textContent = items.length
      ? `按 df 排序的样例，显示 ${items.length} / ${kw.items.length} 条；点任意条目看它命中了哪些文档`
      : '按 df 排序的样例；点任意条目看它命中了哪些文档';
    $('kw-list').innerHTML = items.length ? items.map((k) => `
      <tr>
        <td><span class="tag" title="${esc(k.tag)}">${esc(k.tag)}</span></td>
        <td class="num">${k.df}</td>
        <td class="num">${k.epoch ?? 0}</td>
        <td class="act"><button class="btn btn-ghost btn-xs" data-tag="${esc(k.tag)}">明细</button></td>
      </tr>`).join('') : '<tr><td colspan="4" class="empty-row">云端还没有索引</td></tr>';
    els('[data-tag]').forEach((b) => { b.onclick = () => showEntry(b.dataset.tag); });
  } catch (e) {
    $('kw-list').innerHTML = `<tr><td colspan="4" class="empty-row" style="color:var(--bad)">云端不可达：${esc(e.message)}</td></tr>`;
  }
}

async function showEntry(tag) {
  try {
    const d = await cloud('/api/entry/' + tag);
    const names = {};
    (state.session?.documents || []).forEach((x) => { names[x.doc_id] = x.filename; });
    $('entry-detail').innerHTML = `
      <div class="entry-panel">
        <div class="entry-h">
          <svg class="ic" style="color:var(--brand)"><use href="#i-key"/></svg>
          <span class="tag">${esc(short(tag, 16))}…</span>
          <span class="grow muted">命中 ${d.docs.length} 篇</span>
          <button class="btn btn-ghost btn-xs" id="btn-entry-close">收起</button>
        </div>
        <div class="entry-b">
          ${d.docs.map((x) => `<div class="entry-row">
            <span class="tag">${esc(short(x.doc_id, 12))}…</span>
            <span class="tf">tf = ${x.tf}</span>
            <span>${esc(names[x.doc_id] || '（本地无此文档）')}</span>
          </div>`).join('')}
          <p class="hint" style="margin-top:4px">云端只认得出 docId 假名；文件名需要 K_docid，它没有。</p>
        </div>
      </div>`;
    $('btn-entry-close').onclick = () => { $('entry-detail').innerHTML = ''; };
    $('entry-detail').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  } catch (e) { toast('读取条目失败', 'bad', e.message); }
}

$('btn-refresh-cloud').onclick = () => { loadCloud(); toast('已刷新云端视角', 'ok'); };

/* ================================================================== 账本 */
async function loadLedger() {
  try {
    const l = await cloud('/api/chain/ledger');
    $('chain-stats').innerHTML = `
      <div class="stat"><div class="k"><svg class="ic"><use href="#i-chain"/></svg>区块高度</div>
        <div class="v">${l.height}</div></div>
      <div class="stat"><div class="k"><svg class="ic"><use href="#i-box"/></svg>交易数</div>
        <div class="v">${l.txs.length}</div></div>
      <div class="stat"><div class="k"><svg class="ic"><use href="#i-shield"/></svg>共识难度</div>
        <div class="v">${l.consensus?.difficulty ?? '—'}</div></div>
      <div class="stat"><div class="k"><svg class="ic"><use href="#i-check"/></svg>链自检</div>
        <div class="v" style="font-size:15px;color:${l.verify.ok ? 'var(--ok)' : 'var(--bad)'}">
          ${l.verify.ok ? '完整' : '异常'}</div>
        <div class="s">${l.verify.ok ? '哈希链逐块校验通过' : esc(l.verify.reason || '')}</div></div>`;

    $('tx-summary').textContent = `共 ${l.txs.length} 笔交易 · 显示最近 ${Math.min(12, l.txs.length)} 笔`;
    $('tx-list').innerHTML = l.txs.slice(-12).reverse().map((t) => `
      <tr>
        <td><span class="tag">${esc(t.method)}</span></td>
        <td class="num">${t.block_height}</td>
        <td><span class="tag">${esc(short(t.sender, 12))}…</span></td>
        <td>${t.success
          ? '<span class="badge ok">成功</span>'
          : `<span class="badge bad">失败</span> <span class="muted">${esc(t.error || '')}</span>`}</td>
      </tr>`).join('') || '<tr><td colspan="4" class="empty-row">还没有交易</td></tr>';

    loadAudit();
  } catch (e) {
    $('tx-list').innerHTML = `<tr><td colspan="4" class="empty-row" style="color:var(--bad)">${esc(e.message)}</td></tr>`;
  }
}

async function loadAudit() {
  const kind = state.auditKind;
  try {
    const base = kind === 'cloud' ? CLOUD : CLIENT;
    const d = await req(base, `/api/audit?limit=60&role=${kind}`);
    const rows = (d.cloud || d.client || d.items || []).slice(0, 12);
    $('audit-summary').textContent = rows.length
      ? `同一件事在两侧各留一份记录 · 显示最近 ${rows.length} 条`
      : '同一件事在两侧各留一份记录';
    $('audit-list').innerHTML = rows.length ? rows.map((a) => `
      <tr>
        <td><span class="tag">${esc(a.action)}</span></td>
        <td class="muted">${a.target ? esc(String(a.target).slice(0, 28)) : '—'}</td>
        <td class="muted">${new Date(a.at * 1000).toLocaleString()}</td>
        <td>${a.ok ? '<span class="badge ok">通过</span>' : '<span class="badge bad">被拒绝</span>'}</td>
      </tr>`).join('') : '<tr><td colspan="4" class="empty-row">没有记录</td></tr>';
  } catch (e) {
    $('audit-list').innerHTML = `<tr><td colspan="4" class="empty-row" style="color:var(--bad)">${esc(e.message)}</td></tr>`;
  }
}

els('#audit-tabs .seg').forEach((b) => {
  b.onclick = () => {
    els('#audit-tabs .seg').forEach((x) => x.classList.toggle('is-active', x === b));
    state.auditKind = b.dataset.audit;
    loadAudit();
  };
});

$('btn-verify-chain').onclick = async () => {
  try {
    const v = await cloud('/api/chain/ledger');
    toast(v.verify.ok ? '链完整' : '链异常',
      v.verify.ok ? 'ok' : 'bad',
      v.verify.ok ? `高度 ${v.height} · ${v.txs.length} 笔交易逐块校验通过` : v.verify.reason);
    loadLedger();
  } catch (e) { toast('校验失败', 'bad', e.message); }
};

/* ================================================================== 启动 */
const QS = new URLSearchParams(location.search);

(async () => {
  try {
    await loadSession();
    // 支持 ?view=docs 直接落到某页（先切页，再加载链路，避免空白等待）
    if (QS.get('view')) {
      const target = els('.nav-item').find((b) => b.dataset.view === QS.get('view'));
      if (target) target.click();
    }
    await Promise.all([flowSearch.load('search'), flowIngest.load('ingest')]);
    flowSearch.select('tokenize');
    flowSearch.tab('flow');
    await loadGrants();
    // ?q=糖尿病 直接出结果、?step=decrypt 打开对应源码
    if (QS.get('q')) {
      $('q').value = QS.get('q');
      if (QS.get('mode')) {
        state.mode = QS.get('mode').toUpperCase();
        els('#mode .seg').forEach((x) => x.classList.toggle('is-active', x.dataset.mode === state.mode));
      }
      doSearch();
    } else if (QS.get('step')) {
      flowSearch.select(QS.get('step'));
    }
  } catch (e) {
    $('pill-client').className = 'pill off';
    $('pill-client').innerHTML = '<i class="dot"></i>客户端未连接';
    $('meta').innerHTML = `<div class="side-card-h"><span class="pulse" style="background:var(--bad);box-shadow:none"></span>未连通</div>
      <div class="side-card-b" style="grid-template-columns:1fr;color:var(--muted)">${esc(e.message)}</div>`;
    toast('初始化失败', 'bad', e.message);
  }
})();
