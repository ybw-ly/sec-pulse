/* 每日简报 */
(function () {
  const $ = id => document.getElementById(id);
  const WINDOWS = { '24h': 24, '48h': 48, '7d': 168 };
  let curWindow = '24h';
  let lastBrief = null;

  function miniItem(a, withSummary) {
    const zh = a.title_zh && a.title_zh !== a.title ? a.title_zh : a.title;
    const sub = a.title_zh && a.title_zh !== a.title ? a.title : '';
    return '<div class="lead-item">' +
      '<div class="li-title"><a href="' + SP.esc(a.url) + '" target="_blank" rel="noopener">' + SP.esc(zh) + '</a></div>' +
      (sub ? '<div class="card-title-orig">' + SP.esc(sub) + '</div>' : '') +
      (withSummary && (a.summary_zh || a.summary) ? '<div class="li-sum">' + SP.esc((a.summary_zh || a.summary || '').slice(0, 210)) + '</div>' : '') +
      '<div class="li-meta"><span class="pill ' + SP.sevClass(a.severity) + '">' + SP.esc(a.severity_label) + '</span>' +
      (a.is_kev ? '<span class="pill kev">KEV</span>' : '') +
      (a.cvss ? '<span class="pill cvss">CVSS ' + SP.esc(a.cvss) + '</span>' : '') +
      (a.cve_ids || []).slice(0, 2).map(c => '<span class="pill cve">' + SP.esc(c) + '</span>').join('') +
      (a.affected || []).slice(0, 2).map(c => '<span class="pill proj">' + SP.esc(c) + '</span>').join('') +
      '<span>' + SP.esc(a.source_name) + ' · ' + SP.ago(a.published_at) + '</span>' +
      ' <button class="btn-link js-detail" data-id="' + a.id + '">详情</button></div></div>';
  }

  function renderAi(res) {
    const t = res.text || {};
    const bullets = t.bullets || [];
    const watch = t.watch || [];
    const focus = t.focus || [];
    const html = [];
    if (t.lead) html.push('<div class="ai-lead">' + SP.esc(t.lead) + '</div>');
    if (bullets.length) html.push('<ol class="ai-bullets">' + bullets.map(b => '<li>' + SP.esc(b) + '</li>').join('') + '</ol>');
    if (watch.length) html.push('<div class="ai-watch"><div class="w-title">值得关注</div><ul>' + watch.map(w => '<li>' + SP.esc(w) + '</li>').join('') + '</ul></div>');
    if (focus.length) html.push('<div class="ai-focus">' + focus.map(f => '<span class="chip">' + SP.esc(f) + '</span>').join('') + '</div>');
    $('aiBody').innerHTML = html.join('') || '<div class="empty-state">本地模型未返回有效内容</div>';
    $('aiModel').textContent = (res.model || 'qwen3:14b') + ' · ' + (res.cached ? '缓存于 ' : '生成于 ') + SP.fmtTime(res.created_at);
    $('aiBtn').textContent = '重新生成';
  }

  async function loadAi(force) {
    const btn = $('aiBtn');
    btn.disabled = true; btn.textContent = force ? '生成中…' : '加载中…';
    if (force) $('aiBody').innerHTML = '<div class="loading">本地小模型正在阅读条目并生成简报（约 5–30 秒）…</div>';
    try {
      const res = await SP.api('/api/briefing/ai?window=' + curWindow + '&force=' + (force ? '1' : '0'), force ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' } : undefined);
      renderAi(res);
    } catch (e) {
      if (force) SP.toast('简报生成失败：' + e.message, 'err');
      $('aiBody').innerHTML = '<div class="empty-state">本地模型暂不可用：' + SP.esc(e.message) + '<br>请确认 Ollama 已启动且模型可用。</div>';
      $('aiBtn').textContent = '生成简报';
    } finally {
      btn.disabled = false;
    }
  }

  async function loadBrief() {
    try {
      const b = await SP.api('/api/briefing?window=' + curWindow);
      lastBrief = b;
      $('briefDate').textContent = b.date_cn + ' · 星期' + b.weekday_cn + ' · 过去 ' + b.hours + ' 小时';
      $('bsTotal').textContent = b.total;
      $('bsTotalK').textContent = '情报总量（较上期 ' + (b.delta_pct > 0 ? '+' : '') + b.delta_pct + '%）';
      $('bsCrit').textContent = b.stats.critical_high;
      $('bsKev').textContent = b.stats.kev_in_window;
      $('bsMal').textContent = b.stats.malicious;
      const cov = b.stats.coverage || {};
      $('briefMeta').textContent = '来源健康 ' + (cov.ok || 0) + '/' + (cov.enabled || 0) + ' · 生成于 ' + SP.fmtTime(b.generated_at) + ' · 条目由规则 + 本地小模型共同标注';

      $('briefSections').innerHTML = (b.sections || []).map(sec => {
        const items = sec.items || [];
        return '<section class="panel brief-section">' +
          '<div class="brief-section-head"><span class="bs-dot" style="background:' + sec.color + '"></span>' +
          '<h3>' + SP.esc(sec.label) + '</h3><span class="muted" style="font-size:11.5px">' + SP.esc(sec.desc) + '</span>' +
          '<span class="bs-count">' + sec.count + ' 条 · 精选 ' + items.length + '</span></div>' +
          (items.length ? items.map(a => miniItem(a, true)).join('') : '<div class="muted" style="font-size:12.5px">当前窗口暂无该类别条目</div>') +
          '</section>';
      }).join('');

      $('briefKev').innerHTML = (b.kev_latest || []).slice(0, 6).map(a => {
        const zh = a.title_zh && a.title_zh !== a.title ? a.title_zh : a.title;
        return '<div class="kev-item"><div class="kt"><a href="' + SP.esc(a.url) + '" target="_blank" rel="noopener">' + SP.esc(zh) + '</a></div>' +
          '<div class="km">' + (a.cve_ids || []).slice(0, 2).map(c => '<span class="pill cve">' + SP.esc(c) + '</span>').join('') +
          '<span>' + SP.fmtDate(a.published_at) + '</span> <button class="btn-link js-detail" data-id="' + a.id + '">详情</button></div></div>';
      }).join('') || '<div class="empty-state">暂无</div>';

      $('briefMal').innerHTML = (b.malicious || []).slice(0, 6).map((a, i) => {
        const zh = a.title_zh && a.title_zh !== a.title ? a.title_zh : a.title;
        return '<div class="rank-row"><div class="rank-num">' + (i + 1) + '</div><div class="rank-main">' +
          '<div class="rank-title"><a href="' + SP.esc(a.url) + '" target="_blank" rel="noopener">' + SP.esc(zh) + '</a></div>' +
          '<div class="rank-meta"><span>' + SP.esc(a.source_name) + ' · ' + SP.ago(a.published_at) + '</span>' +
          ' <button class="btn-link js-detail" data-id="' + a.id + '">详情</button></div></div></div>';
      }).join('') || '<div class="empty-state">暂无</div>';

      $('briefCov').innerHTML =
        '<div class="bar-row"><span class="bl-name">正常来源</span><span class="bl-track"><span class="bl-fill" style="width:' + (cov.enabled ? Math.round((cov.ok || 0) / cov.enabled * 100) : 0) + '%"></span></span><span class="bl-cnt">' + (cov.ok || 0) + '</span></div>' +
        '<div class="bar-row"><span class="bl-name">异常来源</span><span class="bl-track"><span class="bl-fill" style="width:' + (cov.enabled ? Math.round((cov.error || 0) / cov.enabled * 100) : 0) + '%;background:linear-gradient(90deg,#ef4444,#b91c1c)"></span></span><span class="bl-cnt">' + (cov.error || 0) + '</span></div>' +
        '<div class="bar-row"><span class="bl-name">待抓取</span><span class="bl-track"><span class="bl-fill" style="width:' + (cov.enabled ? Math.round((cov.idle || 0) / cov.enabled * 100) : 0) + '%;background:#64748b"></span></span><span class="bl-cnt">' + (cov.idle || 0) + '</span></div>' +
        '<div class="muted" style="font-size:11.5px;margin-top:6px">共 ' + (cov.enabled || 0) + ' 个启用来源 · <a href="/sources.html" style="color:var(--accent)">查看来源详情 →</a></div>';
    } catch (e) {
      SP.toast('简报加载失败：' + e.message, 'err');
    }
  }

  function switchWindow(w) {
    curWindow = w;
    document.querySelectorAll('#briefWinSeg button').forEach(b => b.classList.toggle('active', b.dataset.win === w));
    loadBrief();
    loadAi(false);
  }

  document.addEventListener('click', e => {
    const b = e.target.closest('.js-detail');
    if (b) { SP.openArticle(b.dataset.id); return; }
    const w = e.target.closest('#briefWinSeg button');
    if (w) switchWindow(w.dataset.win);
  });
  $('aiBtn').addEventListener('click', () => loadAi(true));

  SP.llmPill();
  loadBrief();
  loadAi(false);
})();
