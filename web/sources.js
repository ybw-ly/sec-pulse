/* 来源健康 */
(function () {
  const $ = id => document.getElementById(id);
  let curGroup = '';
  let all = null;
  let timer = null;

  const KIND_LABEL = { rss: 'RSS/Atom', cisa_kev: 'JSON(KEV)', github_advisories: 'GitHub API', nvd_api: 'NVD API 2.0', openwall: '邮件列表' };

  function render() {
    if (!all) return;
    const srcs = all.sources.filter(s => !curGroup || s.group === curGroup);
    $('srcBody').innerHTML = srcs.map(s => {
      const st = s.last_status || 'idle';
      const cls = st === 'ok' ? 'ok' : st === 'error' ? 'err' : 'idle';
      const label = st === 'ok' ? '正常' : st === 'error' ? '异常' : '待抓取';
      const last = s.last_fetch_at ? SP.fmtTime(s.last_fetch_at) : '—';
      const err = s.last_error ? '<div class="src-error">' + SP.esc(s.last_error) + '</div>' : (s.last_new ? '<span class="muted">新增 ' + s.last_new + ' 条</span>' : '<span class="muted">—</span>');
      return '<tr>' +
        '<td><div class="s-name"><a href="' + SP.esc(s.homepage || s.url) + '" target="_blank" rel="noopener">' + SP.esc(s.name) + '</a></div>' +
        '<div class="s-pub">' + SP.esc(s.publisher || '') + '</div><span class="s-url" title="' + SP.esc(s.url) + '">' + SP.esc(s.url) + '</span></td>' +
        '<td><span class="pill ' + (s.group === 'advisory' ? 'cat-vuln' : s.group === 'supply' ? 'cat-supply' : s.group === 'research' ? 'cat-research' : s.group === 'cn' ? 'cat-tooling' : 'cat-news') + '">' + SP.esc(s.group_label) + '</span></td>' +
        '<td>' + SP.esc(KIND_LABEL[s.kind] || s.kind) + '<div class="s-pub">' + SP.esc(s.lang) + ' · ' + SP.esc(s.zone) + ' · 每 ' + s.refresh_minutes + ' 分钟</div></td>' +
        '<td><span class="status-pill ' + cls + '">' + label + '</span></td>' +
        '<td class="num" title="' + SP.esc(s.last_fetch_at) + '">' + last + '<div class="s-pub">' + (s.last_ok_at ? '上次正常 ' + SP.ago(s.last_ok_at) : '') + '</div></td>' +
        '<td class="num">' + (s.last_items || 0) + ' / ' + (s.last_new || 0) + '</td>' +
        '<td class="num">' + (s.last_elapsed_ms ? (s.last_elapsed_ms / 1000).toFixed(1) + 's' : '—') + '</td>' +
        '<td class="num">' + (s.total_items || 0) + '</td>' +
        '<td>' + err + '</td></tr>';
    }).join('') || '<tr><td colspan="9"><div class="empty-state">该分组暂无来源</div></td></tr>';
  }

  async function load() {
    try {
      const d = await SP.api('/api/sources');
      all = d;
      const sm = d.summary;
      $('scEnabled').textContent = sm.enabled;
      $('scOk').textContent = sm.ok;
      $('scErr').textContent = sm.error;
      $('scIdle').textContent = sm.idle;
      $('scTotal').textContent = sm.total_articles;
      $('srcMeta').textContent = '共 ' + sm.total + ' 个来源 · ' + sm.enabled + ' 个启用';
      const lr = d.last_refresh;
      $('lastRefresh').textContent = lr ? ('最近一轮刷新 ' + SP.fmtTime(lr.ts) + '：' + lr.ok + ' 成功 / ' + lr.errors + ' 失败 / 新增 ' + lr.new + ' 条') : '';
      render();
    } catch (e) { SP.toast('来源加载失败：' + e.message, 'err'); }
  }

  async function pollRefresh() {
    try {
      const st = await SP.api('/api/refresh/status');
      const state = st.state || {};
      const btn = $('refreshBtn');
      if (state.running) {
        btn.disabled = true; btn.textContent = '刷新中 ' + (state.done || 0) + '/' + (state.total || 0);
        return;
      }
      clearInterval(timer); timer = null;
      btn.disabled = false; btn.textContent = '↻ 刷新源';
      const last = st.last || {};
      SP.toast('源刷新完成：' + (last.ok || 0) + ' 成功 / ' + (last.errors || 0) + ' 失败 / 新增 ' + (last.new || 0) + ' 条', (last.errors || 0) > 0 ? 'err' : '');
      load();
      SP.llmPill();
    } catch (e) {
      clearInterval(timer); timer = null;
      $('refreshBtn').disabled = false; $('refreshBtn').textContent = '↻ 刷新源';
    }
  }

  $('refreshBtn').addEventListener('click', async () => {
    try {
      const res = await SP.post('/api/refresh', {});
      $('refreshBtn').disabled = true; $('refreshBtn').textContent = '刷新中…';
      SP.toast(res.started ? '已开始刷新全部启用来源…' : '已有刷新任务在执行中');
      clearInterval(timer);
      timer = setInterval(pollRefresh, 1800);
      setTimeout(pollRefresh, 600);
    } catch (e) { SP.toast('刷新启动失败：' + e.message, 'err'); }
  });

  $('groupTabs').addEventListener('click', e => {
    const b = e.target.closest('button[data-group]'); if (!b) return;
    curGroup = b.dataset.group;
    document.querySelectorAll('#groupTabs button').forEach(x => x.classList.toggle('active', x === b));
    render();
  });

  SP.llmPill();
  load();
  SP.api('/api/refresh/status').then(st => {
    if (st.state && st.state.running) { $('refreshBtn').disabled = true; timer = setInterval(pollRefresh, 1800); pollRefresh(); }
  }).catch(() => {});
})();
