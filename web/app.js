/* 首页情报流 */
(function () {
  const $ = id => document.getElementById(id);
  const S = {
    window: '24h', category: '', severity: '', ecosystem: '', group: '',
    kev: false, cve: false, malicious: false, q: '', sort: 'hot',
    offset: 0, limit: 30, total: 0, loading: false, stats: null, refreshTimer: null,
  };
  const WINDOWS = { '24h': '24 小时', '3d': '3 天', '7d': '7 天', '30d': '30 天' };

  function params(extra) {
    const p = new URLSearchParams();
    p.set('window', S.window);
    if (S.category) p.set('category', S.category);
    if (S.severity) p.set('severity', S.severity);
    if (S.ecosystem) p.set('ecosystem', S.ecosystem);
    if (S.group) p.set('group', S.group);
    if (S.kev) p.set('kev', '1');
    if (S.cve) p.set('cve', '1');
    if (S.malicious) p.set('malicious', '1');
    if (S.q) p.set('q', S.q);
    p.set('sort', S.sort);
    p.set('limit', String(S.limit));
    p.set('offset', String(S.offset));
    if (extra) Object.keys(extra).forEach(k => p.set(k, extra[k]));
    return p.toString();
  }

  function renderStats(st) {
    S.stats = st;
    $('pNum').textContent = st.total;
    $('winLabel').textContent = WINDOWS[S.window] || S.window;
    const d = st.delta_pct;
    const dt = $('deltaText');
    dt.textContent = (d > 0 ? '+' : '') + d + '%';
    dt.className = 'delta ' + (d > 0 ? 'up' : d < 0 ? 'down' : 'flat');
    $('heroMeta').textContent = '（上一时段 ' + st.prev_total + ' 条）';
    $('hsCrit').textContent = st.stats.critical_high;
    $('hsKev').textContent = st.stats.kev_in_window;
    $('hsMal').textContent = st.stats.malicious;
    $('hsLlm').textContent = st.stats.llm_done;
    const cov = st.coverage || {};
    $('heroMeta').textContent += ' · 来源 ' + (cov.ok || 0) + '/' + (cov.enabled || 0) + ' 正常';

    // sparkline
    const series = st.series || [];
    const max = Math.max(1, ...series.map(x => x.severe + x.other));
    $('sparkMeta').textContent = '共 ' + series.reduce((a, b) => a + b.severe + b.other, 0) + ' 条 · 红=严重/高危';
    $('spark').innerHTML = series.map(x => {
      const tot = x.severe + x.other;
      const h = Math.max(3, Math.round(tot / max * 100));
      const sevPct = tot ? Math.round(x.severe / tot * 100) : 0;
      const wd = '日一二三四五六'[new Date(x.date + 'T00:00:00').getDay()];
      return '<div class="spark-col" title="' + x.date + ' · 共 ' + tot + ' 条（严重/高危 ' + x.severe + '）">' +
        '<div class="spark-bar" style="height:' + h + '%">' + (x.severe ? '<div class="spark-sev" style="height:' + sevPct + '%"></div>' : '') + '</div>' +
        '<div class="spark-lab">' + wd + '</div></div>';
    }).join('');

    // category bars
    const cats = st.categories || [];
    const maxCat = Math.max(1, ...cats.map(c => c.count));
    $('catMeta').textContent = WINDOWS[S.window] || '';
    $('catBars').innerHTML = cats.filter(c => c.count > 0).map(c =>
      '<div class="cat-bar"><span class="name">' + SP.esc(c.label) + '</span><span class="track"><span class="bar-fill" style="width:' + Math.max(3, Math.round(c.count / maxCat * 100)) + '%;background:' + c.color + '"></span></span><span class="cnt">' + c.count + '</span></div>'
    ).join('') || '<div class="muted" style="font-size:12px">当前窗口暂无数据</div>';

    // filter lists
    const catList = ['<button class="cat-item' + (!S.category ? ' active' : '') + '" data-cat=""><span class="cat-dot" style="background:#22d3ee"></span><span class="cname">全部类别</span><span class="ccnt">' + st.total + '</span></button>'];
    cats.forEach(c => {
      catList.push('<button class="cat-item' + (S.category === c.id ? ' active' : '') + '" data-cat="' + c.id + '"><span class="cat-dot" style="background:' + c.color + '"></span><span class="cname">' + SP.esc(c.label) + '</span><span class="ccnt">' + c.count + '</span></button>');
    });
    $('catList').innerHTML = catList.join('');

    $('sevList').innerHTML = (st.severities || []).map(s =>
      '<button class="chip' + (S.severity === s.id ? ' active' : '') + '" data-sev="' + s.id + '">' + SP.esc(s.label) + ' ' + s.count + '</button>'
    ).join('');

    $('ecoList').innerHTML = (st.ecosystems || []).map(e =>
      '<button class="chip' + (S.ecosystem === e.name ? ' active' : '') + '" data-eco="' + SP.esc(e.name) + '">' + SP.esc(e.name) + ' ' + e.count + '</button>'
    ).join('') || '<span class="muted" style="font-size:12px">暂无</span>';

    // active chips
    const ac = [];
    if (S.window !== '24h') ac.push(['window', WINDOWS[S.window] || S.window]);
    if (S.category) { const c = cats.find(x => x.id === S.category); ac.push(['category', c ? c.label : S.category]); }
    if (S.severity) { const s = (st.severities || []).find(x => x.id === S.severity); ac.push(['severity', s ? s.label : S.severity]); }
    if (S.ecosystem) ac.push(['ecosystem', S.ecosystem]);
    if (S.group) ac.push(['group', ({ advisory: '漏洞公告', supply: '供应链/生态', research: '研究分析', media: '安全媒体', cn: '中文社区' })[S.group] || S.group]);
    if (S.kev) ac.push(['kev', 'KEV 在野利用']);
    if (S.cve) ac.push(['cve', '含 CVE/GHSA']);
    if (S.malicious) ac.push(['malicious', '恶意包/供应链']);
    if (S.q) ac.push(['q', '搜索：' + S.q]);
    $('activeChips').innerHTML = ac.map(([k, label]) => '<span class="achip">' + SP.esc(label) + '<button data-clear="' + k + '">✕</button></span>').join('');
  }

  async function loadStats() {
    try {
      const st = await SP.api('/api/stats?window=' + encodeURIComponent(S.window));
      renderStats(st);
    } catch (e) { SP.toast('统计加载失败：' + e.message, 'err'); }
  }

  function syncFilterActive() {
    document.querySelectorAll('#groupList .chip').forEach(b => b.classList.toggle('active', b.dataset.group === S.group));
    document.querySelectorAll('[data-quick]').forEach(b => {
      const k = b.dataset.quick;
      b.classList.toggle('active', k === 'kev' ? S.kev : k === 'cve' ? S.cve : S.malicious);
    });
    document.querySelectorAll('#sortSeg button').forEach(b => b.classList.toggle('active', b.dataset.sort === S.sort));
    document.querySelectorAll('#winGrid button').forEach(b => b.classList.toggle('active', b.dataset.win === S.window));
  }

  async function loadArticles(reset) {
    if (S.loading) { if (reset) S.pendingReset=true;return; }
    if (reset) { S.offset = 0; S.total = 0; }
    S.loading = true;
    const moreBtn = $('moreBtn');
    try {
      const res = await SP.api('/api/articles?' + params());
      if(S.pendingReset)return;
      S.total = res.total;
      $('resTotal').textContent = res.total;
      if (reset) $('timeline').innerHTML = '';
      $('timeline').insertAdjacentHTML('beforeend', res.items.map(SP.cardHtml).join(''));
      if (SP.observeAutoTranslate) SP.observeAutoTranslate($('timeline'));
      if (res.total === 0 && S.offset === 0) {
        $('timeline').innerHTML = '<div class="panel empty-state">当前筛选下暂无情报。可以放宽时间窗口、清除筛选，或点击右上角「刷新源」。</div>';
      }
      S.offset += res.items.length;
      moreBtn.classList.toggle('hidden', S.offset >= S.total);
      moreBtn.textContent = '加载更多（已显示 ' + S.offset + ' / ' + S.total + '）';
    } catch (e) {
      SP.toast('情报加载失败：' + e.message, 'err');
    } finally {
      S.loading = false;
      if(S.pendingReset){S.pendingReset=false;loadArticles(true);}
    }
  }

  function reloadAll() {
    syncFilterActive();
    loadStats();
    loadArticles(true);
  }

  function bind() {
    // window buttons
    $('winGrid').addEventListener('click', e => {
      const b = e.target.closest('button[data-win]'); if (!b) return;
      S.window = b.dataset.win; reloadAll();
    });
    // sidebar categories
    $('catList').addEventListener('click', e => {
      const b = e.target.closest('[data-cat]'); if (!b) return;
      S.category = b.dataset.cat; reloadAll();
    });
    $('sevList').addEventListener('click', e => {
      const b = e.target.closest('[data-sev]'); if (!b) return;
      S.severity = S.severity === b.dataset.sev ? '' : b.dataset.sev; reloadAll();
    });
    $('ecoList').addEventListener('click', e => {
      const b = e.target.closest('[data-eco]'); if (!b) return;
      S.ecosystem = S.ecosystem === b.dataset.eco ? '' : b.dataset.eco; reloadAll();
    });
    $('groupList').addEventListener('click', e => {
      const b = e.target.closest('[data-group]'); if (!b) return;
      S.group = S.group === b.dataset.group ? '' : b.dataset.group; reloadAll();
    });
    document.querySelectorAll('[data-quick]').forEach(b => b.addEventListener('click', () => {
      const k = b.dataset.quick;
      if (k === 'kev') S.kev = !S.kev;
      if (k === 'cve') S.cve = !S.cve;
      if (k === 'malicious') S.malicious = !S.malicious;
      reloadAll();
    }));
    // sort
    $('sortSeg').addEventListener('click', e => {
      const b = e.target.closest('button[data-sort]'); if (!b) return;
      S.sort = b.dataset.sort; syncFilterActive(); loadArticles(true);
    });
    let qTimer;
    const search=()=>{
      clearTimeout(qTimer);
      const next=$('q').value.trim();
      if (next!==S.q) {S.q=next;reloadAll();}
    };
    $('q').addEventListener('keydown',e=>{
      if(e.key==='Enter'&&!e.isComposing){e.preventDefault();search();}
      else if(e.key==='Escape'&&!e.isComposing){$('q').value='';search();}
    });
    $('q').addEventListener('input',e=>{
      clearTimeout(qTimer);
      if(!e.isComposing)qTimer=setTimeout(search,350);
    });
    $('q').addEventListener('compositionend',()=>{clearTimeout(qTimer);qTimer=setTimeout(search,350);});
    // active chips clear
    $('activeChips').addEventListener('click', e => {
      const b = e.target.closest('[data-clear]'); if (!b) return;
      const k = b.dataset.clear;
      if (k === 'window') S.window = '24h';
      if (k === 'category') S.category = '';
      if (k === 'severity') S.severity = '';
      if (k === 'ecosystem') S.ecosystem = '';
      if (k === 'group') S.group = '';
      if (k === 'kev') S.kev = false;
      if (k === 'cve') S.cve = false;
      if (k === 'malicious') S.malicious = false;
      if (k === 'q') { S.q = ''; $('q').value = ''; }
      reloadAll();
    });
    $('resetBtn').addEventListener('click', () => {
      Object.assign(S, { window: '24h', category: '', severity: '', ecosystem: '', group: '', kev: false, cve: false, malicious: false, q: '', sort: 'hot' });
      $('q').value = '';
      reloadAll();
    });
    $('sideToggle').addEventListener('click', () => $('sidePanel').classList.toggle('open'));
    // more
    $('moreBtn').addEventListener('click', () => loadArticles(false));
    // card interactions (delegated)
    $('timeline').addEventListener('click', e => {
      const sh = e.target.closest('.js-share'); if (sh) { SP.openShareCard(sh); e.preventDefault(); return; }
      const bg = e.target.closest('.js-bg'); if (bg) { SP.toggleBackground(bg); e.preventDefault(); return; }
      const btn = e.target.closest('.js-detail'); if (btn) { SP.openArticle(btn.dataset.id); e.preventDefault(); return; }
      const tag = e.target.closest('[data-tag]'); if (tag) { e.preventDefault(); S.q = tag.dataset.tag; $('q').value = S.q; reloadAll(); }
    });
    // refresh
    $('refreshBtn').addEventListener('click', startRefresh);
  }

  async function pollRefresh() {
    try {
      const st = await SP.api('/api/refresh/status');
      const state = st.state || {};
      const btn = $('refreshBtn');
      if (state.running) {
        btn.disabled = true;
        btn.textContent = '刷新中 ' + (state.done || 0) + '/' + (state.total || 0);
        return;
      }
      clearInterval(S.refreshTimer); S.refreshTimer = null;
      btn.disabled = false; btn.textContent = '↻ 刷新源';
      const last = st.last || {};
      SP.toast('源刷新完成：' + (last.ok || 0) + ' 成功 / ' + (last.errors || 0) + ' 失败 / 新增 ' + (last.new || 0) + ' 条', (last.errors || 0) > 0 ? 'err' : '');
      reloadAll();
      SP.llmPill();
    } catch (e) {
      clearInterval(S.refreshTimer); S.refreshTimer = null;
      $('refreshBtn').disabled = false; $('refreshBtn').textContent = '↻ 刷新源';
    }
  }

  async function startRefresh() {
    try {
      const res = await SP.post('/api/refresh', {});
      const btn = $('refreshBtn');
      btn.disabled = true; btn.textContent = '刷新中…';
      SP.toast(res.started ? '已开始刷新全部启用来源…' : '已有刷新任务在执行中');
      clearInterval(S.refreshTimer);
      S.refreshTimer = setInterval(pollRefresh, 1800);
      setTimeout(pollRefresh, 600);
    } catch (e) { SP.toast('刷新启动失败：' + e.message, 'err'); }
  }

  function init() {
    bind();
    if (SP.applyAutoTrUI) SP.applyAutoTrUI();
    const trBtn = $('autoTrBtn');
    if (trBtn && SP.toggleAutoTranslate) trBtn.addEventListener('click', () => SP.toggleAutoTranslate());
    const qs = new URLSearchParams(location.search);
    if (qs.get('q')) { S.q = qs.get('q'); $('q').value = S.q; }
    if (qs.get('window') && WINDOWS[qs.get('window')]) S.window = qs.get('window');
    syncFilterActive();
    SP.llmPill();
    loadStats();
    loadArticles(true);
    // resume polling if a refresh is already running
    SP.api('/api/refresh/status').then(st => {
      if (st.state && st.state.running) { $('refreshBtn').disabled = true; S.refreshTimer = setInterval(pollRefresh, 1800); pollRefresh(); }
    }).catch(() => {});
  }
  init();
})();
