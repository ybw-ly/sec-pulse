/* 经纬 • 共享阅读界面。只读取本站的公开信源列表，保留各站原生业务逻辑。 */
(() => {
  'use strict';
  const root = document.documentElement;
  if (!root.dataset.suite) return;
  const key = 'jingwei.reading.theme';
  const query = new URL(location.href);
  const valid = s => s === 'dark' || s === 'light';
  let theme = 'light';
  try {
    const given = query.searchParams.get('jw-mode');
    if (valid(given)) {
      theme = given;
      query.searchParams.delete('jw-mode');
      history.replaceState(history.state, '', query);
      localStorage.setItem(key, theme);
    } else if (valid(localStorage.getItem(key))) theme = localStorage.getItem(key);
  } catch (_) { /* Private windows and standalone receivers can disable storage. */ }
  root.dataset.theme = theme;
  const $ = (selector, parent = document) => parent.querySelector(selector);
  const all = (selector, parent = document) => [...parent.querySelectorAll(selector)];
  const platform = root.dataset.suite;
  const insert = (parent, tag, css, text) => {
    const element = document.createElement(tag);
    if (css) element.className = css;
    if (text != null) element.textContent = String(text);
    parent.append(element);
    return element;
  };
  const fmt = n => Number(n).toLocaleString('zh-CN');
  const local = ['127.0.0.1', 'localhost', '[::1]'].includes(location.hostname);
  const offline = location.protocol === 'file:';
  const gatewayDomains = new Set(['news','event','books','oss','trpg','acg'].map(k => k+'.example.com'));
  const clock = new Intl.DateTimeFormat('zh-CN',{timeZone:'Asia/Shanghai',month:'long',day:'numeric',weekday:'long'});
  const short = new Intl.DateTimeFormat('zh-CN',{timeZone:'Asia/Shanghai',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hour12:false});
  function applyTheme(mode) {
    theme = mode;
    root.dataset.theme = theme;
    const dark = mode === 'dark', btn = $('#jw-theme');
    if (!btn) return;
    btn.setAttribute('aria-pressed', String(dark));
    btn.title = btn.ariaLabel = dark ? '切换到浅色' : '切换到深色';
    $('span',btn).textContent = dark ? '浅色' : '深色';
    const meta = $('meta[name="theme-color"]');
    if (meta) meta.content = dark ? '#191d20' : '#faf9f6';
    all('.suite-sites a').forEach(a => {
      const url = new URL(a.dataset.public);
      if (local) {
        url.protocol = 'http:';
        url.hostname = location.hostname;
        url.port = a.dataset.port;
      }
      url.searchParams.set('jw-mode',mode);
      a.href = url.href;
    });
    window.dispatchEvent(new CustomEvent('jw-theme', {detail:mode}));
  }
  function installGateway() {
    const host = $('#wr-site-tabs'), apps = $('#jw-apps');
    if (!host || !apps) return;
    /* Reuse gateway-provided nodes and permission checks, never reconstruct restricted links. */
    all('a[href]',host).forEach(a => {
      try {
        if (gatewayDomains.has(new URL(a.href).hostname)) a.classList.add('jw-duplicate');
      } catch (_) {}
    });
    all('details',host).forEach(d => {
      const links = all('a,button',d);
      if (links.length) {
        links.forEach(a => d.before(a));
        d.hidden = true;
      }
    });
    $('.jw-pop',apps).append(host);
    apps.hidden = false;
  }
  function wireNavigation() {
    const line = $('.suite-header');
    if (!line) return;
    installGateway();
    const today = () => { const e = $('#jw-date'); e.textContent = clock.format(new Date()).replace('星期',' 星期'); };
    today();
    document.addEventListener('visibilitychange', () => { if (!document.hidden) today(); });
    const menus = all('details.jw-drop');
    const close = except => menus.forEach(d=>{if(d !== except) d.open=false;});
    for (const d of menus) {
      d.addEventListener('toggle',()=>{if(d.open) close(d);});
      d.addEventListener('focusout',e=>{if(e.relatedTarget && !d.contains(e.relatedTarget))d.open=false;});
    }
    document.addEventListener('click',e=>{if(!e.target.closest('.jw-drop') || e.target.closest('a,button'))close();});
    document.addEventListener('keydown',e=>{
      if(e.key==='Escape') {
        const opened=menus.find(d=>d.open);
        if (opened) { close(); $('summary',opened).focus(); }
      }
    });
    $('#jw-theme').addEventListener('click',()=>{
      applyTheme(theme === 'dark'?'light':'dark');
      try { localStorage.setItem(key,theme); } catch (_) {}
    });
    window.addEventListener('storage',e=>{if(e.key===key && valid(e.newValue))applyTheme(e.newValue);});
    applyTheme(theme);
    const views = $('.suite-nav #viewTabs');
    if (views) {
      const update=()=>all('button[data-view]',views).forEach(e=>{
        if(e.classList.contains('active'))e.setAttribute('aria-current','page');
        else e.removeAttribute('aria-current');
      });
      new MutationObserver(update).observe(views,{subtree:true,attributes:true,attributeFilter:['class']});
      update();
    }
    const translate = $('.jw-actions .jw-translate');
    if(translate) {
      const reflect = () => {
        const pressed = translate.getAttribute('aria-pressed');
        const on = pressed == null ? translate.matches('.active,.is-on,.on,.toggle-on') || /[开啟]$/.test(translate.textContent.trim()) : pressed === 'true';
        translate.dataset.on = String(on);
        translate.setAttribute('aria-label','自动翻译，当前'+(on?'已开':'已关'));
      };
      new MutationObserver(reflect).observe(translate,{attributes:true,childList:true,attributeFilter:['aria-pressed','class']});
      reflect();
    }
    const search = $('.jw-search input');
    if(search && !search.getAttribute('aria-label'))search.setAttribute('aria-label',search.placeholder || '搜索本站');
    if(offline) {
      for (const e of all('.suite-nav a[href^="/"]')) e.href='https://news.example.com'+e.getAttribute('href');
      const brand = $('.jw-home');
      if(brand)brand.href='https://news.example.com/';
    }
  }
  function wireDialog(dialog, button, open) {
    if (!dialog || !button) return;
    const closer = $('.jw-close',dialog);
    button.addEventListener('click',()=>{
      open();
      if (!dialog.open) {
        dialog.showModal();
        root.classList.add('jw-locked');
        button.setAttribute('aria-expanded','true');
      }
    });
    closer.addEventListener('click',()=>dialog.close());
    dialog.addEventListener('close',()=>{
      root.classList.remove('jw-locked');
      button.setAttribute('aria-expanded','false');
      if (button.isConnected)button.focus({preventScroll:true});
    });
    dialog.addEventListener('click', e => {
      if (e.target!==dialog) return;
      const b=dialog.getBoundingClientRect();
      if (e.clientX < b.left || e.clientX>b.right || e.clientY<b.top || e.clientY>b.bottom) dialog.close();
    });
    dialog.addEventListener('keydown',e=>{ if(e.key==='Escape'||e.key==='/')e.stopPropagation(); });
  }
  function wireFilters() {
    const pane = $('.jw-filters'), popup = $('#jw-filters');
    if (!pane || !popup) return;
    const marker = document.createComment('filters');
    pane.before(marker);
    const restore=()=>{ if (popup.contains(pane)) marker.after(pane); };
    popup.addEventListener('close',restore);
    const wide = matchMedia('(min-width: 981px)');
    wide.addEventListener('change',()=>{if(wide.matches && popup.open){popup.close();restore();}});
    wireDialog(popup,$('#jw-filter-open'),()=>{$('.jw-filter-body',popup).append(pane);});
    $('.jw-filter-done',popup).addEventListener('click',()=>popup.close());
  }
  const feeds={
    news:['/api/feeds','feeds','last_count','最近返回'],
    event:['/api/sources','items','signal_count','关联线索'],
    acg:['/api/sources','sources','total_articles','已收录'],
    oss:['/api/sources','sources','total_items','累计收录'],
    books:['/api/sources','sources','total_count','已收录'],
    trpg:['/api/intel/sources','sources','total_seen','累计发现']
  };
  function statusOf(s) {
    const enabled=![false,0,'0'].includes(s.enabled);
    const raw=String(s.last_status??'').toLowerCase();
    const at=s.last_fetch_at||s.last_sync_at||s.fetched_at;
    if(!enabled)return ['off','停用'];
    if(/^(fetching|running|pending)$/.test(raw))return ['wait','采集中'];
    if(/^(304|not_modified|unchanged)$/.test(raw))return ['ok','无变更'];
    if(/^(empty|no_items)$/.test(raw))return ['alert','无返回'];
    if(/^(ok|success|200|2\d\d)$/.test(raw) || (platform==='trpg' && Boolean(s.ok)))return ['ok','正常'];
    if(/^(429|rate_limited)$/.test(raw)|| /\b429\b/.test(s.last_error||''))return ['alert','限流'];
    if (!at && !s.last_error) return ['wait','待采集'];
    return ['alert','需复查'];
  }
  function sourceDialog() {
    const popup=$('#jw-health'), trigger=$('#jw-health-open');
    if (!popup || !trigger || !feeds[platform]) return;
    const input=$('#jw-find'), options=$('#jw-select'), list=$('#jw-results'), note=$('#jw-summary');
    const [path, prop, count, label]=feeds[platform];
    const changes=JSON.parse(popup.dataset.changes);
    let rows=[], request=null;
    const queryResults=()=>{
      const q=input.value.trim().toLocaleLowerCase();
      const show=rows.filter(s=>{
        switch(options.value) {
          case 'alert':if(s.state!=='alert')return false;break;
          case 'added':if(s.change!=='新增')return false;break;
          case 'other':if(!s.change || s.change==='新增')return false;break;
          case 'off':if(s.state!=='off')return false;break;
          case 'wait':if(s.state!=='wait')return false;break;
        }
        return s.key.includes(q);
      });
      list.replaceChildren();
      $('#jw-count').textContent=fmt(show.length)+' 个结果';
      if (!show.length) {
        insert(list,'p','jw-blank','没有匹配的信源。试试其他名称，或选择全部。');
        return;
      }
      const part=document.createDocumentFragment();
      for (const s of show) {
        const li=insert(part,'li','jw-source'), body=insert(li,'div','jw-info'), head=insert(body,'div','jw-name');
        let url;
        try { url=new URL(s.homepage||s.home); } catch (_) {}
        if(url && ['https:','http:'].includes(url.protocol) && !url.username && !url.password) {
          const link=insert(head,'a','',s.name||s.id);
          link.href=url.href;link.target='_blank';link.rel='noopener noreferrer';link.title='打开信源主页';
        } else insert(head,'b','',s.name||s.id);
        if(s.change)insert(head,'span','jw-change',s.change);
        const at=new Date(s.last_fetch_at||s.last_sync_at||s.fetched_at||'');
        const info=insert(body,'small','',[
          s.country_label||s.region||s.country||s.zone,
          s.language_label||s.lang||s.language,
          s.kind==='telegram'?'Telegram':s.group_label||s.desk_label,
          Number.isFinite(+at)?'采集 '+short.format(at):'尚未采集',
          s[count]!=null?label+' '+fmt(s[count]):''
        ].filter(Boolean).join(' · '));
        if(Number.isFinite(+at))info.title=at.toLocaleString('zh-CN',{timeZone:'Asia/Shanghai'})+'（北京时间）';
        if (s.state==='alert') {
          let why=String(s.last_error||'').match(/\b(40[01349]|410|429|50[0-4])\b/);
          const hint=why?'HTTP '+why[0]:/timeout|timed out|超时/i.test(s.last_error||'')?'连接超时':/SSL|TLS|certificate/i.test(s.last_error||'')?'加密连接失败':'';
          if(hint)insert(body,'small','jw-warn',hint);
        }
        insert(li,'strong','jw-state jw-'+s.state,s.caption);
      }
      list.append(part);
    };
    const refresh=async()=>{
      if(request)request.abort();
      const controller=new AbortController();
      request=controller;
      const timer=setTimeout(()=>controller.abort(),45000);
      note.textContent='正在读取本站最近一次采集状态…';
      list.replaceChildren();
      $('#jw-count').textContent='';
      options.disabled=input.disabled=true;
      try{
        const res=await fetch(path,{signal:controller.signal,cache:'no-store',credentials:'same-origin'});
        if(!res.ok)throw new Error();
        const data=await res.json();
        if(!Array.isArray(data[prop]))throw new Error();
        if(request!==controller)return;
        const order={alert:0,wait:1,ok:2,off:3};
        rows=data[prop].filter(s=>s.kind!=='discord'||s.enabled).map(s=>{
          const [state,caption]=statusOf(s), change=changes[String(s.id).toLowerCase()]||'';
          return {...s,state,caption,change,key:[s.name,s.publisher,s.id,s.country_label,s.country,s.group_label,s.desk_label,s.kind,s.language_label,s.lang,s.language,s.home,s.homepage].filter(Boolean).join(' ').toLocaleLowerCase()};
        }).sort((a,b)=>order[a.state]-order[b.state]||Number(b.change==='新增')-Number(a.change==='新增')||String(a.name).localeCompare(String(b.name),'zh-CN'));
        const n=status=>rows.filter(r=>r.state===status).length;
        note.textContent='共 '+fmt(rows.length)+' 个 · 启用 '+fmt(rows.length-n('off'))+' · 异常 '+n('alert')+' · 待采集或进行中 '+n('wait');
        for(const o of options.options){
          if(o.value==='added')o.textContent='本次新增（'+rows.filter(r=>r.change==='新增').length+'）';
        }
        options.disabled=input.disabled=false;
        queryResults();
      } catch (_) {
        if (request!==controller)return;
        note.textContent='暂时无法读取信源。请检查本站连接或登录状态，再点「重读」。';
      } finally {
        clearTimeout(timer);
        if (request===controller)request=null;
      }
    };
    input.addEventListener('input',queryResults);
    options.addEventListener('change',queryResults);
    $('#jw-reload').addEventListener('click',refresh);
    popup.addEventListener('close',()=>{ if(request)request.abort();request=null; });
    wireDialog(popup,trigger,()=>{input.value='';options.value='';refresh();});
  }
  function setupTables() {
    for (const table of all('table.jw-status-table')) {
      const columns = all('thead th',table).map(th=>th.textContent.trim());
      const query = table.classList.contains('jw-sources-table') ? $('#jw-table-q') : null;
      const apply = () => {
        const needle = (query?.value||'').trim().toLocaleLowerCase();
        let matches=0, total=0;
        for (const row of table.tBodies[0].rows) {
          const cells=[...row.cells];
          if(cells.length<2)continue;
          ++total;
          cells.forEach((cell,i)=>{
            cell.dataset.label=columns[i] || '';
            cell.classList.toggle('jw-no-value', !cell.textContent.trim() && !cell.querySelector('svg,button,i'));
          });
          const keep=!needle || row.textContent.toLocaleLowerCase().includes(needle);
          row.hidden=!keep;
          if(keep)++matches;
        }
        if(query)$('#jw-matched').textContent=total ? (needle?'匹配 '+matches+' / '+total:'共 '+total+' 个信源'):'';
      };
      if (query)query.addEventListener('input', apply);
      if(table.tBodies[0]) {
        new MutationObserver(apply).observe(table.tBodies[0],{childList:true,subtree:true});
        apply();
      }
    }
  }
  function ready() {
    setupTables();
    wireNavigation();
    wireFilters();
    sourceDialog();
  }
  if (document.readyState==='loading')document.addEventListener('DOMContentLoaded',ready,{once:true});
  else ready();
})();

/* SecPulse shared helpers */
(function () {
  const SP = {};
  SP.esc = function (s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  };
  SP.api = async function (path, opts) {
    const res = await fetch(path, opts || {});
    let js = null;
    try { js = await res.json(); } catch (e) { js = { ok: false, error: 'bad json' }; }
    if (!res.ok || js.ok === false) {
      const err = new Error((js && js.error) || ('HTTP ' + res.status));
      err.data = js;
      throw err;
    }
    return js;
  };
  SP.post = function (path, body) {
    return SP.api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
  };
  SP.pad = n => String(n).padStart(2, '0');
  SP.fmtTime = function (iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso).slice(0, 16);
    const now = new Date();
    return SP.pad(d.getMonth() + 1) + '-' + SP.pad(d.getDate()) + ' ' + SP.pad(d.getHours()) + ':' + SP.pad(d.getMinutes());
  };
  SP.fmtDate = function (iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso).slice(0, 10);
    return d.getFullYear() + '-' + SP.pad(d.getMonth() + 1) + '-' + SP.pad(d.getDate());
  };
  SP.ago = function (iso) {
    if (!iso) return '—';
    const d = new Date(iso).getTime();
    if (isNaN(d)) return '—';
    const s = Math.max(0, (Date.now() - d) / 1000);
    if (s < 60) return '刚刚';
    if (s < 3600) return Math.floor(s / 60) + ' 分钟前';
    if (s < 86400) return Math.floor(s / 3600) + ' 小时前';
    if (s < 86400 * 30) return Math.floor(s / 86400) + ' 天前';
    return SP.fmtDate(iso);
  };
  SP.winLabel = function (w) {
    return ({ '24h': '24 小时', '48h': '48 小时', '3d': '3 天', '7d': '7 天', '30d': '30 天' })[w] || w;
  };
  SP.sevClass = function (sev) {
    return ({ critical: 'sev-critical', high: 'sev-high', medium: 'sev-medium', low: 'sev-low', info: 'sev-info' })[sev] || 'sev-info';
  };
  SP.catClass = function (cat) { return 'cat-' + (cat || 'news'); };
  SP.toast = function (msg, kind) {
    const el = document.getElementById('toast');
    if (!el) return;
    el.textContent = msg;
    el.className = 'toast show' + (kind ? ' ' + kind : '');
    clearTimeout(SP._toastTimer);
    SP._toastTimer = setTimeout(() => { el.className = 'toast'; }, 3600);
  };
  SP.llmPill = async function () {
    const pill = document.getElementById('llmPill');
    if (!pill) return;
    try {
      const st = await SP.api('/api/llm/status');
      const ok = st.available && st.online;
      pill.classList.toggle('on', !!ok);
      pill.classList.toggle('off', !ok);
      const txt = document.getElementById('llmText');
      if (txt) txt.textContent = ok ? ('本地模型 ' + st.model) : '本地模型离线';
      const dot = pill.querySelector('.dot');
      pill.title = ok
        ? ('Ollama ' + st.base_url + ' · ' + st.model + ' · 队列 待处理 ' + (st.queue.pending + st.queue.retry) + ' / 已完成 ' + st.queue.done)
        : ('未检测到本地模型：' + ((st.models || []).join(', ') || 'Ollama 不可达'));
    } catch (e) {
      pill.classList.add('off');
      const txt = document.getElementById('llmText');
      if (txt) txt.textContent = '本地模型离线';
    }
  };
  SP.articleModal = function () {
    let modal = document.getElementById('modal');
    if (!modal) {
      modal = document.createElement('div');
      modal.id = 'modal';
      modal.className = 'modal hidden';
      modal.innerHTML = '<div class="modal-card panel"><button class="modal-close icon-btn" id="modalClose">✕</button><div id="modalBody"></div></div>';
      document.body.appendChild(modal);
      modal.addEventListener('click', e => {
        if (e.target === modal || e.target.id === 'modalClose') modal.classList.add('hidden');
      });
      document.addEventListener('keydown', e => { if (e.key === 'Escape') modal.classList.add('hidden'); });
    }
    return modal;
  };
  SP.openArticle = async function (id) {
    const modal = SP.articleModal();
    const body = document.getElementById('modalBody');
    body.innerHTML = '<div class="loading">加载详情…</div>';
    modal.classList.remove('hidden');
    try {
      const res = await SP.api('/api/article?id=' + id);
      const a = res.article;
      const chips = [];
      (a.cve_ids || []).forEach(c => chips.push('<span class="chip cve">' + SP.esc(c) + '</span>'));
      (a.affected || []).forEach(c => chips.push('<span class="chip proj">' + SP.esc(c) + '</span>'));
      (a.ecosystems || []).forEach(c => chips.push('<span class="chip eco">' + SP.esc(c) + '</span>'));
      (a.tags || []).forEach(c => chips.push('<span class="chip">#' + SP.esc(c) + '</span>'));
      let rel = '';
      if (a.related && a.related.length) {
        rel = '<div class="m-sec"><div class="m-title">相关情报（共享 CVE/GHSA）</div><div class="m-rel">' +
          a.related.map(r => '<a href="' + SP.esc(r.url) + '" target="_blank" rel="noopener" class="m-rel-item"><span class="pill ' + SP.sevClass(r.severity) + '">' + SP.esc(r.severity_label) + '</span> ' + SP.esc(r.title_zh || r.title) + ' <span class="muted">· ' + SP.esc(r.source_name) + '</span></a>').join('') + '</div></div>';
      }
      let llm = '';
      if (a.llm_model) {
        llm = '<div class="m-sec"><span class="muted">本地模型研判：' + SP.esc(a.llm_model) + ' · ' + SP.fmtTime(a.llm_at) + '</span></div>';
      }
      body.innerHTML =
        '<div class="m-head"><span class="pill ' + SP.sevClass(a.severity) + '">' + SP.esc(a.severity_label) + '</span>' +
        '<span class="pill ' + SP.catClass(a.category) + '">' + SP.esc(a.category_label) + '</span>' +
        (a.is_kev ? '<span class="pill kev">KEV 在野利用</span>' : '') +
        (a.is_malicious ? '<span class="pill mal">恶意包</span>' : '') +
        (a.cvss ? '<span class="pill cvss">CVSS ' + SP.esc(a.cvss) + '</span>' : '') + '</div>' +
        '<h2 class="m-article-title">' + SP.esc(a.title_zh || a.title) + '</h2>' +
        (a.title_zh && a.title_zh !== a.title ? '<div class="m-orig">' + SP.esc(a.title) + '</div>' : '') +
        '<div class="m-meta muted">' + SP.esc(a.source_name) + ' · ' + SP.fmtTime(a.published_at) + ' · <a href="' + SP.esc(a.url) + '" target="_blank" rel="noopener">查看原文 ↗</a></div>' +
        (a.summary_zh ? '<div class="m-sec"><div class="m-title">摘要</div><p>' + SP.esc(a.summary_zh) + '</p></div>' : '') +
        (a.summary ? '<div class="m-sec"><div class="m-title">原文摘要</div><p class="muted">' + SP.esc(a.summary) + '</p></div>' : '') +
        (chips.length ? '<div class="m-sec"><div class="chip-row">' + chips.join('') + '</div></div>' : '') +
        llm + rel;
    } catch (e) {
      body.innerHTML = '<div class="empty-state">加载失败：' + SP.esc(e.message) + '</div>';
    }
  };
  SP.cardHtml = function (a) {
    const titleZh = a.title_zh || '';
    const showZh = titleZh && titleZh !== a.title;
    const primary = showZh ? titleZh : a.title;
    const sub = showZh ? ('<div class="card-title-orig">' + SP.esc(a.title) + '</div>') : '';
    const sum = a.summary_zh || a.summary || '';
    const badges = [];
    if (a.is_kev) badges.push('<span class="pill kev">KEV 在野利用</span>');
    if (a.is_malicious) badges.push('<span class="pill mal">恶意包</span>');
    if (a.cvss) badges.push('<span class="pill cvss">CVSS ' + SP.esc(a.cvss) + '</span>');
    (a.cve_ids || []).slice(0, 3).forEach(c => badges.push('<span class="pill cve">' + SP.esc(c) + '</span>'));
    (a.affected || []).slice(0, 3).forEach(c => badges.push('<span class="pill proj">' + SP.esc(c) + '</span>'));
    (a.ecosystems || []).slice(0, 3).forEach(c => badges.push('<span class="pill eco">' + SP.esc(c) + '</span>'));
    (a.tags || []).filter(t => !/^(KEV|恶意包|勒索软件)$/.test(t)).slice(0, 4).forEach(t => badges.push('<button class="pill tag" data-tag="' + SP.esc(t) + '">#' + SP.esc(t) + '</button>'));
    const llmBadge = a.llm_status === 'done' ? '<span class="llm-tag" title="由本地小模型 ' + SP.esc(a.llm_model) + ' 生成中文摘要">本地模型</span>' : '';
    return '<article class="card ' + SP.sevClass(a.severity) + '" data-id="' + a.id + '">' +
      '<div class="card-strip"></div>' +
      '<div class="card-body">' +
      '<div class="card-top"><span class="pill ' + SP.sevClass(a.severity) + '">' + SP.esc(a.severity_label) + '</span>' +
      '<span class="pill ' + SP.catClass(a.category) + '">' + SP.esc(a.category_label) + '</span>' +
      '<span class="card-source">' + SP.esc(a.source_name) + '</span><span class="card-time" title="' + SP.esc(a.published_at) + '">' + SP.ago(a.published_at) + '</span></div>' +
      '<h3 class="card-title"><a href="' + SP.esc(a.url) + '" target="_blank" rel="noopener">' + SP.esc(primary) + '</a></h3>' +
      (!showZh ? '<div class="card-title-tr" hidden></div>' : '') + sub +
      (sum ? '<p class="card-summary">' + SP.esc(sum.length > 230 ? sum.slice(0, 228) + '…' : sum) + ' ' + llmBadge + '</p>' : '') +
      '<div class="card-bg" data-bg-panel="' + a.id + '" hidden></div>' +
      (badges.length ? '<div class="chip-row">' + badges.join('') + '</div>' : '') +
      '<div class="card-foot"><a href="' + SP.esc(a.url) + '" target="_blank" rel="noopener" class="link-out">原文 ↗</a>' +
      '<button class="btn-link js-bg" type="button" data-id="' + a.id + '" title="用本机 Ollama 生成背景介绍">背景介绍</button>' +
      '<button class="btn-link js-share" type="button" data-id="' + a.id + '" title="生成分享卡片">分享卡片</button>' +
      '<button class="btn-link js-detail" data-id="' + a.id + '">详情 / 研判</button></div>' +
      '</div></article>';
  };

  SP.openShareCard = async function (btn) {
    if (!window.ShareCard) { SP.toast('分享卡片脚本未加载', true); return; }
    const id = btn && btn.dataset.id;
    if (!id) return;
    try {
      const res = await SP.api('/api/article?id=' + encodeURIComponent(id));
      const a = res.article || {};
      window.ShareCard.open({
        site: '开源安全脉冲 · OSS SECURITY PULSE', stamp: 'OSS SECURITY INTELLIGENCE · SHARE', accent: '#22d3ee',
        badge: [a.severity_label, a.category_label, a.is_kev ? 'KEV 在野利用' : ''].filter(Boolean).join(' · '),
        title: a.title_zh || a.title || '', original: (a.title_zh && a.title_zh !== a.title) ? a.title : '',
        summary: a.summary_zh || a.summary || '', source: a.source_name || '', time: a.published_at || '',
        tags: (a.cve_ids || []).concat(a.ecosystems || []).slice(0, 5), url: a.url || '',
        note: '本地模型研判 / 译文仅供参考，请以原始公告为准',
      });
    } catch (e) {
      SP.toast('分享卡片加载失败：' + (e.message || e), true);
    }
  };

  SP.toggleBackground = function (btn) {
    const id = btn && btn.dataset.id;
    const card = btn && btn.closest('.card');
    const panel = card && card.querySelector('.card-bg');
    if (!id || !panel) return;
    if (panel.dataset.loaded === '1') {
      panel.hidden = !panel.hidden;
      btn.textContent = panel.hidden ? '背景介绍' : '收起背景';
      return;
    }
    if (btn.dataset.loading === '1') return;
    btn.dataset.loading = '1';
    btn.textContent = '生成中…';
    panel.hidden = false;
    panel.innerHTML = '<span class="bg-loading">正在用本机 Ollama 生成背景介绍…</span>';
    SP.api('/api/background?id=' + encodeURIComponent(id)).then(res => {
      if (res && res.ok && res.background) {
        panel.dataset.loaded = '1';
        panel.innerHTML = '<span class="bg-label">背景介绍</span>' + SP.esc(res.background);
        btn.textContent = '收起背景';
      } else {
        panel.innerHTML = '<span class="bg-error">背景介绍生成失败：' + SP.esc((res && res.error) || '未知错误') + '</span>';
        btn.textContent = '重试背景';
      }
    }).catch(e => {
      panel.innerHTML = '<span class="bg-error">背景介绍生成失败：' + SP.esc((e && e.message) || '网络错误') + '</span>';
      btn.textContent = '重试背景';
    }).finally(() => { btn.dataset.loading = '0'; });
  };
  /* ---------------- 自动中译（默认开启；可见卡片按需翻译标题，仅本机 Ollama 后端处理并缓存） ---------------- */
  SP.trOn = function () {
    try { return localStorage.getItem('secpulse:autoTranslate') !== '0'; } catch (e) { return true; }
  };
  SP._trCache = {};
  try { SP._trCache = JSON.parse(localStorage.getItem('secpulse:trCache') || '{}') || {}; } catch (e) { SP._trCache = {}; }
  SP._trQueue = [];
  SP._trActive = 0;
  SP._trInflight = {};
  SP._trSave = function () {
    try {
      const keys = Object.keys(SP._trCache);
      if (keys.length > 400) keys.slice(0, keys.length - 400).forEach(k => { delete SP._trCache[k]; });
      localStorage.setItem('secpulse:trCache', JSON.stringify(SP._trCache));
    } catch (e) {}
  };
  SP.translateText = function (text) {
    const key = String(text || '').trim();
    if (!key) return Promise.resolve('');
    if (SP._trCache[key]) return Promise.resolve(SP._trCache[key]);
    if (SP._trInflight[key]) return SP._trInflight[key];
    const p = new Promise((resolve, reject) => {
      SP._trQueue.push({ text: key, resolve, reject });
      SP._pumpTr();
    });
    SP._trInflight[key] = p;
    p.then(tr => { if (tr) { SP._trCache[key] = tr; SP._trSave(); } })
      .catch(() => {}).finally(() => { delete SP._trInflight[key]; });
    return p;
  };
  SP._pumpTr = function () {
    while (SP._trActive < 3 && SP._trQueue.length) {
      const job = SP._trQueue.shift();
      SP._trActive++;
      SP.post('/api/translate', { text: job.text, target: 'zh-CN' })
        .then(res => job.resolve((res && res.translated) || ''))
        .catch(err => job.reject(err))
        .finally(() => { SP._trActive--; SP._pumpTr(); });
    }
  };
  SP.translateCard = function (card) {
    if (!SP.trOn()) return;
    const el = card.querySelector('.card-title-tr');
    if (!el) return;
    const a = card.querySelector('.card-title a');
    const text = ((a && a.textContent) || '').trim();
    if (!text || /[\u3400-\u9fff]/.test(text)) return;
    if (SP._trCache[text]) { el.textContent = '中译：' + SP._trCache[text]; el.hidden = false; return; }
    el.textContent = '中译中…'; el.hidden = false;
    SP.translateText(text).then(tr => {
      if (!tr) { el.hidden = true; return; }
      if (!SP.trOn() || !card.isConnected) return;
      el.textContent = '中译：' + tr; el.hidden = false;
    }).catch(() => { el.hidden = true; });
  };
  SP.observeAutoTranslate = function (root) {
    if (!SP.trOn()) return;
    const scope = root || document;
    const cards = scope.querySelectorAll('.card[data-id]');
    if (!('IntersectionObserver' in window)) {
      cards.forEach(c => { if (c.querySelector('.card-title-tr') && !c.dataset.trSeen) { c.dataset.trSeen = '1'; SP.translateCard(c); } });
      return;
    }
    if (!SP._trIo) {
      SP._trIo = new IntersectionObserver(entries => {
        entries.forEach(en => { if (en.isIntersecting) { SP._trIo.unobserve(en.target); SP.translateCard(en.target); } });
      }, { rootMargin: '280px 0px' });
    }
    cards.forEach(c => {
      if (c.querySelector('.card-title-tr') && !c.dataset.trSeen) { c.dataset.trSeen = '1'; SP._trIo.observe(c); }
    });
  };
  SP.applyAutoTrUI = function () {
    const b = document.getElementById('autoTrBtn');
    if (!b) return;
    const on = SP.trOn();
    b.classList.toggle('active', on);
    b.setAttribute('aria-pressed', String(on));
    b.textContent = on ? '自动中译 · 开' : '自动中译 · 关';
  };
  SP.toggleAutoTranslate = function () {
    const wasOn = SP.trOn();
    try { localStorage.setItem('secpulse:autoTranslate', wasOn ? '0' : '1'); } catch (e) {}
    SP.applyAutoTrUI();
    document.querySelectorAll('.card[data-id]').forEach(c => { delete c.dataset.trSeen; });
    if (!wasOn) {
      SP.observeAutoTranslate(document);
    } else {
      document.querySelectorAll('.card-title-tr').forEach(el => { el.hidden = true; el.textContent = ''; });
    }
  };
  window.SP = SP;
})();
