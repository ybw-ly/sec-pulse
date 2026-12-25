/* 威胁雷达 */
(function () {
  const $ = id => document.getElementById(id);

  function rankRow(n, a, extraMeta) {
    const zh = a.title_zh && a.title_zh !== a.title ? a.title_zh : a.title;
    const sub = a.title_zh && a.title_zh !== a.title ? '<div class="card-title-orig">' + SP.esc(a.title) + '</div>' : '';
    const chips = [];
    (a.cve_ids || []).slice(0, 2).forEach(c => chips.push('<span class="pill cve">' + SP.esc(c) + '</span>'));
    if (a.cvss) chips.push('<span class="pill cvss">CVSS ' + SP.esc(a.cvss) + '</span>');
    (a.affected || []).slice(0, 2).forEach(c => chips.push('<span class="pill proj">' + SP.esc(c) + '</span>'));
    (a.ecosystems || []).slice(0, 2).forEach(c => chips.push('<span class="pill eco">' + SP.esc(c) + '</span>'));
    if (a.is_kev) chips.push('<span class="pill kev">KEV</span>');
    if (a.is_malicious) chips.push('<span class="pill mal">恶意包</span>');
    return '<div class="rank-row">' +
      '<div class="rank-num">' + n + '</div>' +
      '<div class="rank-main"><div class="rank-title"><a href="' + SP.esc(a.url) + '" target="_blank" rel="noopener">' + SP.esc(zh) + '</a></div>' + sub +
      (a.summary_zh ? '<div class="li-sum" style="color:#9fb2c8;font-size:12.4px;margin-top:3px">' + SP.esc(a.summary_zh) + '</div>' : '') +
      '<div class="rank-meta"><span class="pill ' + SP.sevClass(a.severity) + '">' + SP.esc(a.severity_label) + '</span>' + chips.join('') +
      '<span>' + SP.esc(a.source_name) + ' · ' + SP.ago(a.published_at) + '</span>' + (extraMeta || '') +
      ' <button class="btn-link js-detail" data-id="' + a.id + '">详情</button></div></div></div>';
  }

  async function load() {
    try {
      const d = await SP.api('/api/radar');
      $('radarMeta').textContent = '生成时间 ' + SP.fmtTime(d.generated_at);
      $('rsKev').textContent = d.totals.kev_total;
      $('rsTop').textContent = d.top_vulns.length;
      $('rsMal').textContent = d.malicious.length;
      $('rsEco').textContent = d.ecosystems.length;
      $('rsAll').textContent = d.totals.articles_30d;

      $('kevList').innerHTML = (d.kev_latest || []).map(a => {
        const zh = a.title_zh && a.title_zh !== a.title ? a.title_zh : a.title;
        return '<div class="kev-item"><div class="kt"><a href="' + SP.esc(a.url) + '" target="_blank" rel="noopener">' + SP.esc(zh) + '</a></div>' +
          '<div class="km"><span class="pill kev">KEV</span>' + (a.cve_ids || []).slice(0, 2).map(c => '<span class="pill cve">' + SP.esc(c) + '</span>').join('') +
          (a.affected || []).slice(0, 2).map(c => '<span class="pill proj">' + SP.esc(c) + '</span>').join('') +
          '<span>加入日期 ' + SP.fmtDate(a.published_at) + '</span><span class="pill ' + SP.sevClass(a.severity) + '">' + SP.esc(a.severity_label) + '</span>' +
          ' <button class="btn-link js-detail" data-id="' + a.id + '">详情</button></div>' +
          (a.summary_zh ? '<div class="li-sum" style="color:#9fb2c8;font-size:12.4px;margin-top:4px">' + SP.esc(a.summary_zh) + '</div>' : '') + '</div>';
      }).join('') || '<div class="empty-state">暂无 KEV 数据</div>';

      $('topList').innerHTML = (d.top_vulns || []).map((a, i) => rankRow(i + 1, a)).join('') || '<div class="empty-state">暂无高危漏洞</div>';
      $('malList').innerHTML = (d.malicious || []).map((a, i) => rankRow(i + 1, a)).join('') || '<div class="empty-state">暂无恶意包/供应链动态</div>';

      $('ecoBars').innerHTML = (d.ecosystems || []).map(e =>
        '<div class="bar-row"><span class="bl-name" title="' + SP.esc(e.name) + '">' + SP.esc(e.name) + '</span>' +
        '<span class="bl-track"><span class="bl-fill" style="width:' + Math.max(3, e.pct) + '%"></span></span>' +
        '<span class="bl-cnt">' + e.count + '</span></div>'
      ).join('') || '<div class="empty-state">暂无生态数据</div>';

      $('projCloud').innerHTML = (d.projects || []).map((p, i) =>
        '<button class="chip" data-proj="' + SP.esc(p.name) + '" style="font-size:' + (i < 3 ? 13.5 : 12.5) + 'px">' + SP.esc(p.name) + ' <span class="muted">×' + p.count + '</span></button>'
      ).join('') || '<div class="empty-state">暂无项目数据</div>';
    } catch (e) {
      SP.toast('雷达加载失败：' + e.message, 'err');
      $('radarMeta').textContent = '加载失败';
    }
  }

  document.addEventListener('click', e => {
    const b = e.target.closest('.js-detail');
    if (b) { SP.openArticle(b.dataset.id); return; }
    const p = e.target.closest('[data-proj]');
    if (p) { location.href = '/?q=' + encodeURIComponent(p.dataset.proj); }
  });

  SP.llmPill();
  load();
})();
