/* 倒窜货处理台账 · 前端逻辑（无依赖 pako 除外） */
(function () {
  'use strict';

  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.prototype.slice.call((root || document).querySelectorAll(sel));
  const ROLE_ORDER = ['dealer', 'store', 'salesperson', 'regional_manager'];
  const PAGE_CASES = 20;
  const PAGE_PEOPLE = 30;

  const state = {
    meta: null,
    payload: null,
    year: null,
    yearData: null,
    cases: [],
    people: [],
    personByKey: new Map(),
    tab: 'cases',
    filters: { company: '', unit: '', kind: '', role: '', personKey: '', special: '', q: '' },
    page: 1,
    openCase: null,
    peopleFilters: { role: '', unit: '', q: '', sort: 'count' },
    peoplePage: 1,
    drawerKey: null,
    drawerPerson: null,
    calcRate: 'below',
    env: null,
    decrypting: false,
  };

  /* ---------------- 工具 ---------------- */
  const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
  const norm = (v) => String(v == null ? '' : v).replace(/\s+/g, '').toLowerCase();
  const fmtQty = (v) => {
    const n = Number(v) || 0;
    return n.toLocaleString('zh-CN', { maximumFractionDigits: 2 });
  };
  const fmtInt = (v) => (Number(v) || 0).toLocaleString('zh-CN');
  const fmtDateTime = (iso) => {
    if (!iso) return '';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    const p = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
  };
  const roleLabel = (r) => {
    const map = (state.meta && state.meta.roleOptions) || {};
    return map[r] || { dealer: '经销商', store: '门店', salesperson: '业务员', regional_manager: '大区经理' }[r] || r;
  };
  const kindClass = (k) => ({ '处罚': 'badge-k1', '整改': 'badge-k2', '规劝': 'badge-k3' }[k] || 'badge-soft');
  const kindBadge = (k) => `<span class="badge ${kindClass(k)}">${esc(k)}</span>`;
  const unitOf = (c) => c.unit || (c.bu || c.cu || '未分事业部');
  const unitShort = (u) => String(u || '').replace('产品事业部', '事业部');
  const splitKey = (key) => {
    const idx = String(key).indexOf('|');
    return [key.slice(0, idx), key.slice(idx + 1)];
  };
  const pKey = (role, name) => `${role}|${name}`;
  let toastTimer = null;
  function toast(msg) {
    const el = $('#toast');
    el.textContent = msg;
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.hidden = true; }, 2200);
  }
  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  /* ---------------- 解密 ---------------- */
  async function decodeEnv(env, password) {
    if (!window.crypto || !window.crypto.subtle) throw new Error('no-crypto');
    const salt = b64ToBytes(env.salt);
    const iv = b64ToBytes(env.iv);
    const cipher = b64ToBytes(env.data);
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: env.iter, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']
    );
    let plainBuf;
    try {
      plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
    } catch (err) {
      throw new Error('bad-password');
    }
    let bytes = new Uint8Array(plainBuf);
    if (env.enc === 'gzip') {
      if (window.pako && window.pako.ungzip) {
        bytes = window.pako.ungzip(bytes);
      } else if (typeof DecompressionStream !== 'undefined') {
        const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
        bytes = new Uint8Array(await new Response(stream).arrayBuffer());
      } else {
        throw new Error('no-gzip');
      }
    }
    const text = new TextDecoder('utf-8').decode(bytes);
    return JSON.parse(text);
  }

  async function loadEnv() {
    if (state.env) return state.env;
    const res = await fetch('data.enc', { cache: 'no-store' });
    if (!res.ok) throw new Error('network');
    state.env = await res.json();
    return state.env;
  }

  async function tryUnlock(password, silent) {
    if (state.decrypting) return;
    state.decrypting = true;
    const btn = $('#login-submit');
    const errEl = $('#login-error');
    const setLoading = (on) => {
      if (btn) { btn.disabled = on; btn.textContent = on ? '正在解密…' : '进入台账'; }
    };
    if (!silent) errEl.textContent = '';
    setLoading(true);
    try {
      const env = await loadEnv();
      const payload = await decodeEnv(env, password);
      initPayload(payload);
      try { sessionStorage.setItem('dc_pw', password); } catch (e) { /* ignore */ }
      enterApp();
    } catch (err) {
      state.decrypting = false;
      setLoading(false);
      let msg = '密码不正确，请重新输入';
      if (err && err.message === 'network') msg = '台账数据加载失败，请检查网络后重试';
      else if (err && (err.message === 'no-crypto' || err.message === 'no-gzip')) msg = '当前浏览器版本不支持加密模块，请用系统浏览器（Safari / Chrome）打开';
      if (silent) { try { sessionStorage.removeItem('dc_pw'); } catch (e) {} return; }
      errEl.textContent = msg;
      const input = $('#login-password');
      if (input) { input.focus(); input.select(); }
      return;
    }
    state.decrypting = false;
    setLoading(false);
  }

  function enterApp() {
    $('#login-view').hidden = true;
    $('#app-view').hidden = false;
    window.scrollTo(0, 0);
    renderAll();
  }

  function lockApp() {
    try { sessionStorage.removeItem('dc_pw'); } catch (e) {}
    closeDrawer();
    state.payload = null; state.meta = null; state.year = null; state.yearData = null;
    state.cases = []; state.people = []; state.personByKey = new Map();
    state.tab = 'cases'; state.openCase = null; state.page = 1;
    state.filters = { company: '', unit: '', kind: '', role: '', personKey: '', special: '', q: '' };
    state.peopleFilters = { role: '', unit: '', q: '', sort: 'count' }; state.peoplePage = 1;
    $('#app-view').hidden = true;
    $('#login-view').hidden = false;
    const pw = $('#login-password');
    if (pw) { pw.value = ''; pw.focus(); }
    $('#login-error').textContent = '';
    renderYearSwitch();
  }

  /* ---------------- 数据准备 ---------------- */
  function initPayload(payload) {
    state.payload = payload;
    state.meta = payload.meta;
    state.year = String(payload.meta.year);
    state.filters = { company: '', unit: '', kind: '', role: '', personKey: '', special: '', q: '' };
    state.page = 1; state.openCase = null;
    state.peopleFilters = { role: '', unit: '', q: '', sort: 'count' }; state.peoplePage = 1;
    prepareYear(state.year);
  }

  function prepareYear(yearStr) {
    state.year = String(yearStr);
    const yd = state.payload && state.payload.years ? state.payload.years[state.year] : null;
    if (!yd) {
      state.yearData = null; state.cases = []; state.people = []; state.personByKey = new Map();
      return;
    }
    state.yearData = yd;
    const cases = yd.cases;
    const people = yd.people;
    state.cases = cases;
    state.people = people;
    const pmap = new Map();
    people.forEach((p) => {
      pmap.set(pKey(p.r, p.n), p);
      p.key = pKey(p.r, p.n);
      p.roleLabel = roleLabel(p.r);
    });
    state.personByKey = pmap;

    cases.forEach((c) => {
      c.unit = unitOf(c);
      c.roles = new Set(c.per.map((x) => x[1]));
      c.personKeys = c.per.map((x) => pKey(x[1], x[0]));
      const aliasWords = [];
      c.personKeys.forEach((key) => {
        const p = pmap.get(key);
        if (p) { if (p.al) aliasWords.push(p.al.join(' ')); }
      });
      c._hay = norm([
        c.no, c.dt, c.co, c.k, c.bu, c.cu, c.sr, c.tr, c.dn, (c.da || []).join(' '), c.od || '',
        c.on, c.oo || '', c.sn, c.st || '', c.ol, c.spt || '', c.sps || '', c.spr || '',
        c.ol && c.ol.indexOf('第') >= 0 ? '' : '',
        ...c.p.map((x) => x[0]), ...c.per.map((x) => x[0]), aliasWords.join(' ')
      ].join(' ')).toLowerCase();
    });

    people.forEach((p) => {
      p.caseList = [];
      p.qty = 0;
      p.byUnit = {};
      p.lastDate = '';
      p.cs.forEach((idx) => {
        const c = cases[idx - 1];
        if (!c) return;
        p.caseList.push(c);
        p.qty += c.q || 0;
        const u = p.byUnit[c.unit] || (p.byUnit[c.unit] = { n: 0, qty: 0, kinds: { '处罚': 0, '整改': 0, '规劝': 0 }, special: 0 });
        u.n += 1; u.qty += c.q || 0; u.kinds[c.k] = (u.kinds[c.k] || 0) + 1;
        if (c.spt) u.special += 1;
        if ((c.dt || '') > p.lastDate) p.lastDate = c.dt || '';
      });
      p.caseList.sort((a, b) => (b.dt || '').localeCompare(a.dt || '') || b.i - a.i);
      p.count = p.caseList.length;
      p.units = Object.keys(p.byUnit).sort((a, b) => p.byUnit[b].n - p.byUnit[a].n || a.localeCompare(b, 'zh-CN'));
    });
  }

  function allUnits() {
    const set = new Set();
    state.cases.forEach((c) => set.add(c.unit));
    const preferred = ['年份产品事业部', '柔和产品事业部', '星级产品事业部', '能量产品事业部', '金奖事业部'];
    return Array.from(set).sort((a, b) => {
      const ia = preferred.indexOf(a), ib = preferred.indexOf(b);
      if (ia !== -1 || ib !== -1) return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
      return a.localeCompare(b, 'zh-CN');
    });
  }

  function currentStats() {
    return (state.yearData && state.yearData.stats) || null;
  }

  /* ---------------- 渲染：头部 / 年度 ---------------- */
  function renderYearSwitch() {
    const wrap = $('#year-switch');
    if (!wrap || !state.meta) { if (wrap) wrap.innerHTML = ''; return; }
    const years = state.meta.years || [state.meta.year];
    wrap.innerHTML = years.map((y) => `<button type="button" data-year="${y}" class="${String(y) === String(state.year) && state.payload ? 'is-active' : ''}">${y} 年</button>`).join('');
  }

  function renderHero() {
    const meta = state.meta;
    const stats = currentStats();
    const y = state.year || (meta && meta.year) || '';
    $('#hero-eyebrow').textContent = `${y} 年度 · 管理台账`;
    $('#hero-title').textContent = '倒窜货处理总览';
    if (meta) {
      $('#hero-meta').innerHTML = `数据源：${esc(meta.sourceFile)}<br>依据《倒窜货管理办法》${esc(meta.policy.documentNumber)} · 更新 ${esc(fmtDateTime(meta.generatedAt))}`;
    }
    const items = stats ? [
      { v: fmtInt(stats.cases), u: '条', l: '处理记录' },
      { v: fmtQty(stats.quantity), u: '箱', l: '累计窜货数量' },
      { v: fmtInt(stats.dealers), u: '家', l: '涉及经销商' },
      { v: fmtInt(stats.stores), u: '家', l: '涉及门店' },
      { v: fmtInt(stats.staff), u: '人', l: '业务员 / 大区经理' },
      { v: fmtInt(stats.regions), u: '个', l: '覆盖区域' },
    ] : [
      { v: '—', u: '', l: '处理记录' }, { v: '—', u: '', l: '累计窜货数量' }, { v: '—', u: '', l: '涉及经销商' },
      { v: '—', u: '', l: '涉及门店' }, { v: '—', u: '', l: '业务员 / 大区经理' }, { v: '—', u: '', l: '覆盖区域' },
    ];
    $('#hero-band').innerHTML = items.map((it) => `
      <div class="band-cell">
        <div class="band-value">${it.v}${it.u ? `<small>${it.u}</small>` : ''}</div>
        <div class="band-label">${it.l}</div>
      </div>`).join('');
    const footer = $('#footer-source');
    if (footer && meta) {
      footer.textContent = `${meta.org} ${meta.dept} · ${meta.ledger} · 数据源：${meta.sourceFile}（生成于 ${fmtDateTime(meta.generatedAt)}）`;
    }
  }

  function renderAll() {
    renderYearSwitch();
    renderHero();
    renderTabs();
    if (!state.yearData) { renderEmptyYear(); return; }
    $('#year-empty').hidden = true;
    $('#tabs').style.display = '';
    syncCaseControls();
    renderCases();
    renderPeople();
    renderCalcInit();
    renderPolicy();
    renderTabVisibility();
  }

  function renderEmptyYear() {
    $('#tabs').style.display = 'none';
    $$('.tab-panel').forEach((p) => { p.hidden = true; });
    $('#year-empty').hidden = false;
    $('#empty-year-tag').textContent = `${state.year} 年度`;
  }

  function renderTabs() {
    $$('#tabs .tab').forEach((btn) => btn.classList.toggle('is-active', btn.dataset.tab === state.tab));
  }

  function renderTabVisibility() {
    if (!state.yearData) return;
    const tabs = ['cases', 'people', 'calc', 'policy'];
    tabs.forEach((t) => { const el = $(`#tab-${t}`); if (el) el.hidden = t !== state.tab; });
    $('#tabs').style.display = '';
  }

  function switchTab(tab) {
    state.tab = tab;
    renderTabs();
    renderTabVisibility();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  /* ---------------- 筛选：静态控件 ---------------- */
  function syncCaseControls() {
    const f = state.filters;
    const meta = state.meta;
    const comp = $('#f-company');
    comp.innerHTML = `<option value="">全部公司</option>` + meta.companies.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
    comp.value = f.company;

    const unitWrap = $('#f-unit-wrap');
    const unitSel = $('#f-unit');
    const buMap = meta.businessUnitOptionsByCompany || {};
    const buList = f.company && buMap[f.company] ? buMap[f.company] : null;
    if (buList) {
      unitWrap.hidden = false;
      unitSel.innerHTML = `<option value="">全部事业部</option>` + buList.map((u) => `<option value="${esc(u)}">${esc(u)}</option>`).join('');
      unitSel.value = f.unit;
      f.unit = unitSel.value;
    } else {
      unitWrap.hidden = true;
      unitSel.innerHTML = '';
      f.unit = '';
    }

    const roleSel = $('#f-role');
    roleSel.innerHTML = `<option value="">全部角色</option>` + ROLE_ORDER.map((r) => `<option value="${r}">${esc(roleLabel(r))}</option>`).join('');
    roleSel.value = f.role;

    const spec = $('#f-special');
    spec.innerHTML = `<option value="">全部类型</option><option value="normal">常规倒窜货</option><option value="special">用户工程费用酒专项</option>`;
    spec.value = f.special;

    $('#f-q').value = f.q;
    refreshPersonOptions();
  }

  function renderSeg(container, items, active) {
    container.innerHTML = items.map((it) => `
      <button type="button" data-val="${esc(it.val)}" class="${it.val === active ? 'is-active' : ''}">
        ${esc(it.label)}${typeof it.count === 'number' ? `<em>${fmtInt(it.count)}</em>` : ''}
      </button>`).join('');
  }

  function refreshPersonOptions() {
    const f = state.filters;
    const sel = $('#f-person');
    if (!sel) return;
    const base = state.cases.filter((c) => matchCase(c, { ...f, personKey: '' }));
    const counts = new Map();
    base.forEach((c) => {
      c.personKeys.forEach((key) => {
        const role = splitKey(key)[0];
        if (f.role && role !== f.role) return;
        counts.set(key, (counts.get(key) || 0) + 1);
      });
    });
    const arr = Array.from(counts.entries()).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0], 'zh-CN'));
    let html = `<option value="">全部对象</option>`;
    if (f.role) {
      arr.forEach(([key, n]) => {
        html += `<option value="${esc(key)}">${esc(splitKey(key)[1])}（${n} 次）</option>`;
      });
    } else {
      ROLE_ORDER.forEach((role) => {
        const rows = arr.filter(([k]) => splitKey(k)[0] === role);
        if (!rows.length) return;
        html += `<optgroup label="${esc(roleLabel(role))}">`;
        rows.forEach(([key, n]) => {
          html += `<option value="${esc(key)}">${esc(splitKey(key)[1])}（${n} 次）</option>`;
        });
        html += `</optgroup>`;
      });
    }
    sel.innerHTML = html;
    const has = Array.prototype.some.call(sel.options, (o) => o.value === f.personKey);
    sel.value = has ? f.personKey : '';
    f.personKey = sel.value;
  }

  /* ---------------- 案件筛选与渲染 ---------------- */
  function matchCase(c, f) {
    if (f.company && c.co !== f.company) return false;
    if (f.unit && c.unit !== f.unit) return false;
    if (f.kind && c.k !== f.kind) return false;
    if (f.special === 'normal' && c.spt) return false;
    if (f.special === 'special' && !c.spt) return false;
    if (f.role && !c.roles.has(f.role)) return false;
    if (f.personKey && !c.personKeys.includes(f.personKey)) return false;
    if (f.q) {
      const q = norm(f.q);
      if (q && c._hay.indexOf(q) === -1) return false;
    }
    return true;
  }

  function collectCaseFilters() {
    const f = state.filters;
    const baseNoKind = state.cases.filter((c) => matchCase(c, { ...f, kind: '' }));
    const kinds = [
      { val: '', label: '全部类型', count: baseNoKind.length },
      { val: '处罚', label: '处罚', count: baseNoKind.filter((c) => c.k === '处罚').length },
      { val: '整改', label: '整改', count: baseNoKind.filter((c) => c.k === '整改').length },
      { val: '规劝', label: '规劝', count: baseNoKind.filter((c) => c.k === '规劝').length },
    ];
    return { baseNoKind, kinds };
  }

  function renderCases() {
    if (!state.yearData) return;
    const f = state.filters;
    const { baseNoKind, kinds } = collectCaseFilters();
    renderSeg($('#f-kind'), kinds, f.kind);
    const list = baseNoKind.filter((c) => !f.kind || c.k === f.kind);
    const total = list.length;
    const pages = Math.max(1, Math.ceil(total / PAGE_CASES));
    if (state.page > pages) state.page = pages;
    if (state.page < 1) state.page = 1;
    const start = (state.page - 1) * PAGE_CASES;
    const slice = list.slice(start, start + PAGE_CASES);
    if (state.openCase && !slice.some((c) => c.i === state.openCase)) state.openCase = null;

    const summaryParts = [];
    if (f.company) summaryParts.push(f.company);
    if (f.unit) summaryParts.push(f.unit);
    if (f.role) summaryParts.push(roleLabel(f.role));
    if (f.personKey) summaryParts.push(splitKey(f.personKey)[1]);
    if (f.kind) summaryParts.push(`类型：${f.kind}`);
    if (f.special === 'special') summaryParts.push('费用酒专项');
    if (f.special === 'normal') summaryParts.push('常规倒窜货');
    $('#cases-count').innerHTML = `共 <b>${fmtInt(total)}</b> 条案件` + (summaryParts.length ? ` · ${esc(summaryParts.join(' / '))}` : '');

    const wrap = $('#cases-list');
    if (!total) {
      wrap.innerHTML = `<div class="table-card"><div class="empty-box">没有符合条件的案件。<br>可尝试调整筛选条件，或点击「重置筛选」。</div></div>`;
    } else {
      wrap.innerHTML = `<div class="table-card"><div class="table-scroll"><table class="data-table cases-table">
        <thead><tr>
          <th>文号 / 发文日期</th><th>公司 / 事业部</th><th>类型</th><th>窜货流向</th>
          <th>经销商 / 门店</th><th>产品 · 数量</th><th>涉及对象</th><th></th>
        </tr></thead>
        <tbody>${slice.map((c) => renderCaseRow(c)).join('')}</tbody>
      </table></div></div>`;
    }
    renderPager($('#cases-pager'), state.page, pages, total, (p) => { state.page = p; renderCases(); window.scrollTo({ top: Math.max(0, $('.filter-card').offsetTop - 70), behavior: 'smooth' }); });
  }

  function storeCellHtml(c) {
    const parts = [];
    if (c.self) parts.push('<span class="chip badge-self">经销商自销</span>');
    if (c.spt) parts.push(`<span class="chip badge-special">${esc(c.sps || '费用酒')}${c.spr ? ' · ' + esc(c.spr) : ''}</span>`);
    if (!c.self && !c.spt && c.sn) parts.push(`<span class="cell-sub" style="margin:0">门店：${esc(c.sn)}${c.st && c.st !== '/' ? '（' + esc(c.st) + '）' : ''}</span>`);
    if (parts.length) return `<div class="cell-sub" style="margin-top:3px">${parts.join(' ')}</div>`;
    return '';
  }

  function renderCaseRow(c) {
    const f = state.filters;
    const isOpen = state.openCase === c.i;
    const per = f.role ? c.per.filter((x) => x[1] === f.role) : c.per;
    const chips = per.map((x) => {
      const key = pKey(x[1], x[0]);
      const target = (f.personKey && key === f.personKey) || (f.role && x[1] === f.role);
      return `<span class="chip ${target ? 'is-target' : ''}" title="${esc(x[2] || '')}"><span class="chip-role">${esc(roleLabel(x[1]))}</span>${esc(x[0])}</span>`;
    }).join('');
    const products = (c.p && c.p.length)
      ? c.p.map(([n, q]) => `<div class="cell-main" style="font-weight:400">${esc(n)} <span class="cell-num">× ${fmtQty(q)} 箱</span></div>`).join('')
      : `<div class="cell-main" style="font-weight:400">—</div>`;
    const dealer = c.dn
      ? `<div class="cell-main">${esc(c.dn)}</div>`
      : `<div class="cell-main" style="color:var(--muted)">经销商未登记</div>`;
    const owner = c.on ? `<div class="cell-sub">负责人 ${esc(c.on)}</div>` : '';
    const flow = `<div class="flow">${esc(c.sr || '—')}<span class="arrow">→</span>${esc(c.tr || '—')}</div>`;
    return `<tr class="row-main ${isOpen ? 'is-open' : ''}" data-i="${c.i}">
      <td class="doc-cell">
        <div class="no">${esc(c.no || '文号未识别')}</div>
        <div class="dt">${esc(c.dt || '日期未登记')} <span class="m-only">${kindBadge(c.k)}</span></div>
      </td>
      <td class="c-hide-m"><div class="cell-main" style="font-weight:400">${esc(c.co)}</div><div class="cell-sub">${esc(c.bu || c.cu || '未分事业部')}</div></td>
      <td class="c-hide-m">${kindBadge(c.k)}</td>
      <td class="c-td">${flow}</td>
      <td class="c-td">${dealer}${owner}${storeCellHtml(c)}</td>
      <td class="c-td">${products}<div class="cell-sub cell-num">合计 ${fmtQty(c.q)} 箱</div></td>
      <td class="c-td"><div class="chips">${chips || '<span class="cell-sub">—</span>'}</div></td>
      <td class="c-arrow"><span class="icon-btn expand-btn" aria-hidden="true"><svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M6 9l6 6 6-6"/></svg></span></td>
    </tr>${isOpen ? renderCaseDetailRow(c) : ''}`;
  }

  function renderCaseDetailRow(c) {
    const altNotes = [];
    if (c.od) altNotes.push(`原登记商号：${esc(c.od)}（已按同一主体归并至当前商号）`);
    if (c.oo) altNotes.push(`原登记负责人：${esc(c.oo)}`);
    if (c.da && c.da.length) altNotes.push(`历史登记别名：${esc(c.da.join('、'))}`);
    (c.w || []).forEach((w) => altNotes.push(esc(w)));
    const personLinks = c.per.map((x) => {
      const key = pKey(x[1], x[0]);
      const p = state.personByKey.get(key);
      if (!p) return '';
      return `<button type="button" class="person-link" data-pkey="${esc(key)}">
        <span class="chip-role">${esc(roleLabel(x[1]))}</span>${esc(x[0])}
        ${x[2] ? `<span class="res-snippet" title="${esc(x[2])}">${esc(String(x[2]).replace(/\n/g, ' '))}</span>` : ''}
      </button>`;
    }).join('');
    const items = [
      ['公司', c.co], ['事业部 / 计算单元', c.bu || c.cu || '未分事业部'],
      ['处理类型', c.k], ['记录档位', c.ol || '—'],
      ['发文日期', c.dt || '—'], ['发文文号', c.no || '—'],
      ['窜货源区域', c.sr || '—'], ['被窜货区域', c.tr || '—'],
      ['经销商', c.dn || '未登记'], ['经销商负责人', c.on || '—'],
      ['窜货门店', c.sn || (c.self ? '经销商自销（无下线门店）' : '—')], ['门店类型', c.st && c.st !== '/' ? c.st : '—'],
      ['窜货数量', `${fmtQty(c.q)} 箱`], ['专项类型', c.spt ? `${c.spt}${c.sps ? ' · ' + c.sps : ''}${c.spr ? ' · ' + c.spr : ''}` : '—'],
    ];
    const grid = items.map(([k, v]) => `<div class="detail-item"><span>${esc(k)}</span><div>${esc(v)}</div></div>`).join('');
    return `<tr class="detail-row"><td colspan="8"><div class="detail-box">
      <div class="detail-grid">${grid}</div>
      <div class="detail-section"><h4>产品明细</h4><div class="chips">${(c.p || []).map(([n, q]) => `<span class="chip">${esc(n)} × ${fmtQty(q)} 箱</span>`).join('') || '—'}</div></div>
      <div class="detail-section"><h4>处理决定（原文）</h4><div class="decision-text">${esc(c.dec || '—')}</div></div>
      <div class="detail-section"><h4>涉及对象 <span style="font-weight:400;color:var(--muted)">（点击查看累计档案）</span></h4><div class="person-links">${personLinks || '<span class="cell-sub">—</span>'}</div></div>
      ${altNotes.length ? `<div class="detail-section"><h4>数据校验提示</h4><ul class="warn-list">${altNotes.map((n) => `<li>${n}</li>`).join('')}</ul></div>` : ''}
    </div></td></tr>`;
  }

  function renderPager(el, page, pages, total, onGo) {
    if (!el) return;
    if (total <= 0) { el.innerHTML = ''; return; }
    el.innerHTML = `
      <button type="button" data-act="prev" ${page <= 1 ? 'disabled' : ''}>上一页</button>
      <span class="pager-info">第 ${page} / ${pages} 页 · 共 ${fmtInt(total)} 条</span>
      <button type="button" data-act="next" ${page >= pages ? 'disabled' : ''}>下一页</button>`;
    el.onclick = (e) => {
      const btn = e.target.closest('button');
      if (!btn || btn.disabled) return;
      if (btn.dataset.act === 'prev' && page > 1) onGo(page - 1);
      if (btn.dataset.act === 'next' && page < pages) onGo(page + 1);
    };
  }

  /* ---------------- 对象累计 ---------------- */
  function filteredPeople() {
    const pf = state.peopleFilters;
    const q = norm(pf.q);
    let list = state.people.filter((p) => {
      if (pf.role && p.r !== pf.role) return false;
      if (pf.unit && !p.byUnit[pf.unit]) return false;
      if (q) {
        const hay = norm([p.n, (p.al || []).join(' '), (p.ow || []).join(' '), p.roleLabel].join(' ')).toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });
    const metric = (p) => {
      if (pf.unit) { const u = p.byUnit[pf.unit]; return { n: u.n, qty: u.qty }; }
      return { n: p.count, qty: p.qty };
    };
    const sort = pf.sort;
    list = list.slice().sort((a, b) => {
      const ma = metric(a), mb = metric(b);
      if (sort === 'count') return mb.n - ma.n || mb.qty - ma.qty || a.n.localeCompare(b.n, 'zh-CN');
      if (sort === 'qty') return mb.qty - ma.qty || mb.n - ma.n || a.n.localeCompare(b.n, 'zh-CN');
      if (sort === 'recent') return (b.lastDate || '').localeCompare(a.lastDate || '') || mb.n - ma.n;
      return a.n.localeCompare(b.n, 'zh-CN');
    });
    return { list, metric };
  }

  function renderPeople() {
    if (!state.yearData) return;
    const pf = state.peopleFilters;
    const counts = { '': state.people.length };
    ROLE_ORDER.forEach((r) => { counts[r] = state.people.filter((p) => p.r === r).length; });
    renderSeg($('#p-role'), [
      { val: '', label: '全部', count: counts[''] },
      ...ROLE_ORDER.map((r) => ({ val: r, label: roleLabel(r), count: counts[r] })),
    ], pf.role);
    const units = allUnits();
    const unitSel = $('#p-unit');
    const curUnit = pf.unit;
    unitSel.innerHTML = `<option value="">全部事业部 / 产品线</option>` + units.map((u) => `<option value="${esc(u)}">${esc(u)}</option>`).join('');
    unitSel.value = units.includes(curUnit) ? curUnit : '';
    pf.unit = unitSel.value;
    $('#p-q').value = pf.q;
    $('#p-sort').value = pf.sort;

    const { list, metric } = filteredPeople();
    const total = list.length;
    const pages = Math.max(1, Math.ceil(total / PAGE_PEOPLE));
    if (state.peoplePage > pages) state.peoplePage = pages;
    if (state.peoplePage < 1) state.peoplePage = 1;
    const start = (state.peoplePage - 1) * PAGE_PEOPLE;
    const slice = list.slice(start, start + PAGE_PEOPLE);
    const scopeText = pf.unit ? `「${esc(pf.unit)}」范围内` : '';
    $('#people-count').innerHTML = `共 <b>${fmtInt(total)}</b> 个对象${scopeText ? '（' + scopeText + '）' : ''}`;

    const wrap = $('#people-list');
    if (!total) {
      wrap.innerHTML = `<div class="table-card"><div class="empty-box">没有符合条件的对象。</div></div>`;
    } else {
      wrap.innerHTML = `<div class="table-card"><div class="table-scroll"><table class="data-table people-table">
        <thead><tr><th>对象</th><th>角色</th><th>累计次数</th><th>累计数量</th><th>事业部分布</th><th>最近记录</th><th></th></tr></thead>
        <tbody>${slice.map((p) => renderPersonRow(p, metric(p))).join('')}</tbody>
      </table></div></div>`;
    }
    renderPager($('#people-pager'), state.peoplePage, pages, total, (p) => {
      state.peoplePage = p; renderPeople();
      window.scrollTo({ top: Math.max(0, $('.tabs').offsetTop), behavior: 'smooth' });
    });
  }

  function renderPersonRow(p, m) {
    const aliases = (p.al || []).slice(0, 2);
    const unitChips = p.units.map((u) => `<span class="chip">${esc(unitShort(u))} ${p.byUnit[u].n}</span>`).join('');
    return `<tr class="row-main" data-pkey="${esc(p.key)}">
      <td class="doc-cell">
        <div class="cell-main">${esc(p.n)}</div>
        ${aliases.length ? `<div class="cell-sub">曾用名：${esc(aliases.join('、'))}${p.al.length > 2 ? ' 等' : ''}</div>` : ''}
        ${p.ow && p.ow.length ? `<div class="cell-sub">负责人：${esc(p.ow.join('、'))}</div>` : ''}
      </td>
      <td class="c-td"><span class="badge badge-soft">${esc(p.roleLabel)}</span></td>
      <td class="c-td cell-num"><b>${fmtInt(m.n)}</b> 次</td>
      <td class="c-td cell-num">${fmtQty(m.qty)} 箱</td>
      <td class="c-td"><div class="chips">${unitChips}</div></td>
      <td class="c-hide-m cell-num" style="color:var(--muted)">${esc(p.lastDate || '—')}</td>
      <td class="c-arrow"><span class="icon-btn" aria-hidden="true"><svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M9 6l6 6-6 6"/></svg></span></td>
    </tr>`;
  }

  /* ---------------- 规则推算 ---------------- */
  function scenariosForRole(role) {
    const policy = state.meta && state.meta.policy;
    if (!policy) return [];
    return policy.scenarios.filter((s) => (s.roles || []).indexOf(role) !== -1);
  }
  function defaultScenarioId(role) {
    return { dealer: 'dealer_sales_policy', store: 'store_sales_policy', salesperson: 'salesperson_dealer', regional_manager: 'manager_dealer' }[role] || '';
  }
  function getScenario(id) {
    return ((state.meta && state.meta.policy && state.meta.policy.scenarios) || []).find((s) => s.id === id) || null;
  }

  /**
   * 按场景计算「第 n 次」对应的处理档位。
   * n 为 1 起始的发生次数（store_liability 场景为年度门店窜货家次）。
   * 返回 { title, result, detail, note, branches }
   */
  function computeTier(scenario, n, rate) {
    if (!scenario) return null;
    n = Math.max(1, Math.floor(Number(n) || 1));
    const kind = scenario.kind;
    const tiers = scenario.rules || [];
    const out = { title: '', result: '', detail: '', note: '', branches: null };
    if (kind === 'store_liability') {
      const t = tiers;
      out.title = `年度第 ${n} 家次`;
      if (n < 2) { out.result = '未达追责档位'; out.detail = '年度门店窜货 1 家次，尚未触发警示通报及奖返利扣转，门店端按倒窜货规定处理。'; return out; }
      if (n < 5) { out.result = t[0].result; out.detail = t[0].detail; }
      else if (n < 8) { out.result = t[1].result; out.detail = t[1].detail; }
      else if (n < 9) { out.result = t[2].result; out.detail = t[2].detail; }
      else { out.result = t[3].result; out.detail = t[3].detail; }
      return out;
    }
    if (kind === 'store') {
      const rule = tiers[Math.min(n, tiers.length) - 1];
      out.title = `第 ${n} 次`;
      out.branches = [
        { label: '异地开瓶率低于 30%', result: rule.below30, detail: rule.detailBelow || '' },
        { label: '异地开瓶率达到 30% 及以上', result: rule.atLeast30, detail: rule.detailAtLeast || '' },
      ];
      if (n > tiers.length) out.note = `已超过 ${tiers.length} 次档位，按第 ${tiers.length} 次（${rule.below30} / ${rule.atLeast30}）执行。`;
      if (rate === 'atleast') { out.result = rule.atLeast30; out.detail = rule.detailAtLeast || ''; }
      else { out.result = rule.below30; out.detail = rule.detailBelow || ''; }
      return out;
    }
    if (kind === 'employee') {
      if (n <= tiers.length) {
        const rule = tiers[n - 1];
        out.title = `第 ${n} 次`;
        out.result = rule.result; out.detail = rule.detail || '';
        if (n === tiers.length) out.note = '第五次后再次发生的，另按《员工违规违纪管理办法》第十四条、第十五条累计升级规则执行。';
      } else {
        out.title = `第 ${n} 次`;
        out.result = '按《员工违规违纪管理办法》累计升级处理';
        out.detail = '已超过本办法列明的次数档位，按《员工违规违纪管理办法》第十四条、第十五条及处分保留期规则累计升级。';
      }
      return out;
    }
    // dealer / fee_dealer / fee_store 等固定四档场景
    const rule = tiers[Math.min(n, tiers.length) - 1];
    out.title = `第 ${n} 次`;
    out.result = rule.result;
    out.detail = rule.detail || '';
    if (n > tiers.length) out.note = `已超过 ${tiers.length} 次档位，按最高档（第 ${tiers.length} 次：${rule.result}）执行。`;
    return out;
  }

  function recHtmlFromTier(tier, scenario, extraNote) {
    if (!tier) return '';
    let html = `<div class="rec-result-main"><span class="k">${esc(scenario.label)} · ${esc(tier.title)}</span><span class="v">${esc(tier.result)}</span></div>`;
    if (scenario.kind === 'store') {
      html += `<div class="rec-branch">${tier.branches.map((b) => `<div>${esc(b.label)}<b>${esc(b.result)}</b><span>${esc(b.detail)}</span></div>`).join('')}</div>`;
    } else if (tier.detail) {
      html += `<div class="rec-detail">${esc(tier.detail)}</div>`;
    }
    if (tier.note) html += `<div class="rec-note">${esc(tier.note)}</div>`;
    if (extraNote) html += `<div class="rec-note">${esc(extraNote)}</div>`;
    return html;
  }

  /* ---------------- 抽屉 ---------------- */
  function openPerson(key) {
    const p = state.personByKey.get(key);
    if (!p) { toast('未找到该对象档案'); return; }
    state.drawerKey = key;
    state.drawerPerson = p;
    renderDrawer(p);
    $('#drawer-mask').hidden = false;
    $('#drawer').classList.add('is-open');
    $('#drawer').setAttribute('aria-hidden', 'false');
    document.body.style.overflow = 'hidden';
    $('#drawer-body').scrollTop = 0;
  }
  function closeDrawer() {
    state.drawerPerson = null;
    const d = $('#drawer');
    if (d) { d.classList.remove('is-open'); d.setAttribute('aria-hidden', 'true'); }
    const m = $('#drawer-mask');
    if (m) m.hidden = true;
    document.body.style.overflow = '';
  }

  function renderDrawer(p) {
    $('#d-role').textContent = `${p.roleLabel} · 累计档案`;
    $('#d-name').textContent = p.n;
    const scenarios = scenariosForRole(p.r);
    const defScenario = defaultScenarioId(p.r);
    const firstUnit = p.units[0] || '';
    const roleAliasLabel = p.r === 'dealer' ? '曾用商号 / 别名' : '别名';
    const bodyParts = [];

    const aliasBits = [];
    if (p.al && p.al.length) aliasBits.push(`<div><b>${roleAliasLabel}：</b>${esc(p.al.join('、'))}</div>`);
    if (p.ow && p.ow.length) aliasBits.push(`<div><b>负责人：</b>${esc(p.ow.join('、'))}</div>`);
    if (aliasBits.length) bodyParts.push(`<div class="d-alias-box">${aliasBits.join('')}</div>`);

    bodyParts.push(`<div class="d-stat-row">
      <div class="d-stat"><b>${fmtInt(p.count)}</b><span>累计处理次数</span></div>
      <div class="d-stat"><b>${fmtQty(p.qty)}</b><span>累计窜货数量（箱）</span></div>
      <div class="d-stat"><b>${p.units.length}</b><span>涉及事业部 / 产品线</span></div>
    </div>`);

    bodyParts.push(`<div class="d-sec-title">事业部分布（累计按事业部独立核算）</div>
      <div class="unit-cards">${p.units.map((u) => {
        const d = p.byUnit[u];
        const k = d.kinds;
        const kinds = [`处罚 ${k['处罚'] || 0}`, `整改 ${k['整改'] || 0}`, `规劝 ${k['规劝'] || 0}`];
        if (d.special) kinds.push(`费用酒专项 ${d.special}`);
        return `<div class="unit-card">
          <div class="u-name">${esc(u)}</div>
          <div class="u-nums"><b>${fmtInt(d.n)}</b> 次 · ${fmtQty(d.qty)} 箱</div>
          <div class="u-kinds">${esc(kinds.join(' · '))}</div>
        </div>`;
      }).join('')}</div>`);

    if (scenarios.length) {
      bodyParts.push(`<div class="d-sec-title">下一次处罚推算</div>
      <div class="rec-card">
        <div class="rec-controls">
          <select id="rec-scenario" aria-label="推算场景">${scenarios.map((s) => `<option value="${esc(s.id)}" ${s.id === defScenario ? 'selected' : ''}>${esc(s.label)}</option>`).join('')}</select>
          <select id="rec-unit" aria-label="事业部">${p.units.map((u) => `<option value="${esc(u)}" ${u === firstUnit ? 'selected' : ''}>${esc(u)}（${p.byUnit[u].n} 次）</option>`).join('')}</select>
        </div>
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:10px">
          <label for="rec-count" style="font-size:12px;color:var(--muted)">年度累计次数</label>
          <input id="rec-count" type="number" min="1" step="1" value="${p.byUnit[firstUnit] ? p.byUnit[firstUnit].n : 1}" style="height:32px;width:82px;border:1px solid #d9d4c7;border-radius:8px;padding:0 8px">
          <span id="rec-count-hint" style="font-size:11.5px;color:var(--muted)">按该事业部已登记次数自动带入，可修改</span>
        </div>
        <div id="rec-out"></div>
      </div>`);
    }

    bodyParts.push(`<div class="d-sec-title">累计记录明细（${fmtInt(p.count)} 条，按时间倒序）</div>`);
    bodyParts.push(`<ul class="timeline">${p.caseList.map((c) => renderTimelineItem(c)).join('')}</ul>`);

    $('#drawer-body').innerHTML = bodyParts.join('');
    updateDrawerRec();
  }

  function renderTimelineItem(c) {
    const bits = [];
    if (c.spt) bits.push(`<span class="chip badge-special">${esc(c.sps || '费用酒')}${c.spr ? ' · ' + esc(c.spr) : ''}</span>`);
    if (c.self) bits.push(`<span class="chip badge-self">经销商自销</span>`);
    const metaBits = [];
    if (c.sr || c.tr) metaBits.push(`${esc(c.sr || '—')} → ${esc(c.tr || '—')}`);
    if (c.sn && !c.spt && !c.self) metaBits.push(`门店：${esc(c.sn)}`);
    const odBit = c.od ? `<div class="tl-meta" style="color:var(--amber)">原登记商号：${esc(c.od)}</div>` : '';
    return `<li class="tl-item">
      <div class="tl-top">${esc(c.dt || '日期未登记')} ${kindBadge(c.k)} <span class="chip">${esc(c.bu || c.cu || '未分事业部')}</span><span>${esc(c.no || '')}</span></div>
      <div class="tl-title">${esc((c.p || []).map(([n, q]) => `${n} × ${fmtQty(q)} 箱`).join('、') || '—')} · 共 ${fmtQty(c.q)} 箱 ${bits.join(' ')}</div>
      <div class="tl-meta">${esc(metaBits.join(' · '))}</div>
      ${odBit}
      <button type="button" class="tl-link" data-jump="${c.i}">查看案件详情 →</button>
    </li>`;
  }

  function updateDrawerRec() {
    const p = state.drawerPerson;
    if (!p) return;
    const scSel = $('#rec-scenario');
    const unitSel = $('#rec-unit');
    const countInput = $('#rec-count');
    const out = $('#rec-out');
    if (!scSel || !unitSel || !out) return;
    const scenario = getScenario(scSel.value);
    if (!scenario) { out.innerHTML = ''; return; }
    const unit = unitSel.value;
    let n = Math.max(1, Math.floor(Number(countInput.value) || 1));
    const nextN = n + 1;
    const isLiability = scenario.kind === 'store_liability';
    const hint = $('#rec-count-hint');
    if (hint) hint.textContent = isLiability ? '默认带入该事业部累计次数，请按责任经销商年度门店窜货家次修改' : '按该事业部已登记次数自动带入，可修改';
    const tier = computeTier(scenario, nextN);
    let extra = '';
    if (scenario.kind === 'employee') extra = '业务员、大区经理累计按所属事业部记录次数计算；管理失职与费用支持类分别对应不同档位表。';
    else if (isLiability) extra = '连带责任按责任经销商年度累计门店窜货家次计算（2 家次起警示通报，5 家次起扣转奖返利），被扣奖励、返利同步计入被窜货区域经销商。';
    else if (scenario.id === 'dealer_sales_policy') extra = '甘肃、陕西、青海、宁夏所辖经销商适用四档；其他销售公司、地区第一次即按第一档标准处罚。';
    else if (scenario.id === 'store_sales_policy') extra = '同时查处 2 个及以上商品的，按数量最高的商品计次；非甘肃、陕西、青海、宁夏市场按第一次标准处理。';
    const basis = isLiability
      ? `按输入的门店窜货家次 ${n} 家次计，本次追加后为年度第 ${nextN} 家次`
      : `该事业部已登记 ${n} 次，本次按年度第 ${nextN} 次计`;
    out.innerHTML = recHtmlFromTier(tier, scenario, extra) +
      `<div class="rec-note">推算口径：${esc(basis)}；依据《倒窜货管理办法》（${esc(state.meta.policy.documentNumber)}），仅供参考，最终以审批文件为准。</div>`;
  }

  /* ---------------- 累计认定计算器 ---------------- */
  function fillCalcKindOptions() {
    const sel = $('#c-kind');
    if (!sel || sel.options.length) return;
    sel.innerHTML = `<option value="dealer">${esc(roleLabel('dealer'))}</option><option value="store">${esc(roleLabel('store'))}</option>`;
  }
  function fillCalcPersonOptions() {
    const sel = $('#c-person');
    const kind = $('#c-kind').value;
    const q = norm($('#c-person-search') ? $('#c-person-search').value : '');
    const base = state.people.filter((p) => p.r === kind);
    const opts = base.map((p) => `<option value="${esc(p.key)}">${esc(p.n)}（${p.count}次）</option>`).join('');
    sel.innerHTML = `<option value="">— 选择台账内对象 —</option>${opts}<option value="__manual__">手动输入名称（台账外新对象）</option>`;
    $('#c-manual-wrap').hidden = true;
  }
  function fillCalcUnitOptions() {
    const sel = $('#c-unit');
    if (!sel) return;
    const units = allUnits();
    const cur = sel.value;
    sel.innerHTML = units.map((u) => `<option value="${esc(u)}">${esc(u)}</option>`).join('');
    if (units.includes(cur)) sel.value = cur;
  }

  function renderCalcInit() {
    fillCalcKindOptions();
    fillCalcPersonOptions();
    fillCalcUnitOptions();
    if ($('#c-qty').value === '') $('#c-qty').value = '2';
    // 场景推算
    const scenarioSel = $('#r-scenario');
    const policy = state.meta.policy;
    const cur = scenarioSel.value;
    scenarioSel.innerHTML = policy.scenarios.map((s) => `<option value="${esc(s.id)}">${esc(s.label)}</option>`).join('');
    if (cur && getScenario(cur)) scenarioSel.value = cur;
    toggleRate();
    if (!$('#c-result').dataset.done) $('#c-result').innerHTML = `<div class="cr-tip">选择对象与事业部后点击「开始核算」，系统将汇总本年度已有记录并判定本次应按处罚文件还是整改处理。</div>`;
    if (!$('#r-result').dataset.done) runScenarioCalc();
    if ($('#c-result').dataset.done) runRecognition();
  }

  function updateCalcPersonState() {
    const manual = $('#c-person').value === '__manual__';
    $('#c-manual-wrap').hidden = !manual;
    if (manual) $('#c-manual').focus();
  }

  function personCasesForUnit(p, unit) {
    if (!p) return [];
    if (!unit) return p.caseList;
    return p.caseList.filter((c) => c.unit === unit);
  }

  function runRecognition() {
    if (!state.yearData) return;
    const kind = $('#c-kind').value;
    const personKey = $('#c-person').value;
    const manual = personKey === '__manual__';
    const unit = $('#c-unit').value;
    const qty = Math.max(0, Number($('#c-qty').value) || 0);
    let p = null;
    let displayName = '';
    if (manual) {
      displayName = ($('#c-manual').value || '').trim() || '手动对象';
      if (!$('#c-manual').value.trim()) { toast('请填写手动对象名称'); return; }
    } else if (personKey) {
      p = state.personByKey.get(personKey);
      if (!p) { toast('请选择对象'); return; }
      displayName = p.n;
    } else {
      toast('请先选择对象，或选择「手动输入名称」');
      return;
    }
    const history = personCasesForUnit(p, unit);
    const n0 = history.length;
    const q0 = history.reduce((s, c) => s + (c.q || 0), 0);
    const totalN = n0 + 1;
    const totalQ = Math.round((q0 + qty) * 100) / 100;
    const tCount = totalN >= 3;
    const tQty = totalQ >= 5;
    const punish = tCount || tQty;
    const roleName = roleLabel(kind);
    const escName = esc(displayName);
    const scopeName = unit || '未分事业部';

    const figs = `
      <div class="cr-fig"><b>${fmtInt(n0)}</b><span>本年度已登记次数</span></div>
      <div class="cr-fig"><b>${fmtQty(q0)}</b><span>本年度已登记数量（箱）</span></div>
      <div class="cr-fig"><b>${fmtInt(totalN)}</b><span>含本次累计次数</span></div>
      <div class="cr-fig"><b>${fmtQty(totalQ)}</b><span>含本次累计数量（箱）</span></div>`;

    const condCount = `累计次数 ${totalN} 次（门槛 3 次）：<b>${tCount ? '已达标' : '未达标'}</b>`;
    const condQty = `累计数量 ${fmtQty(totalQ)} 箱（门槛 5 箱）：<b>${tQty ? '已达标' : '未达标'}</b>`;
    let verdictLine;
    if (punish) {
      const hits = [];
      if (tCount) hits.push(`年度累计 ${totalN} 次，达到「3 次及以上」`);
      if (tQty) hits.push(`年度累计 ${fmtQty(totalQ)} 箱，达到「5 箱及以上」`);
      verdictLine = `<div class="cr-line"><span class="em">认定违反倒窜货管理规定</span>：${hits.join('；')}。本次应按<b>处罚文件</b>处理。</div>`;
    } else {
      const needN = 3 - totalN;
      const needQ = Math.round((5 - totalQ) * 100) / 100;
      verdictLine = `<div class="cr-line">尚未达到累计认定条件：还差 <b>${needN}</b> 次，或 <b>${fmtQty(needQ)}</b> 箱。本次按<b>整改</b>处理（规劝整改 / 限期整改），本次记录纳入年度累计。</div>`;
    }

    const histDates = history.slice().sort((a, b) => (a.dt || '').localeCompare(b.dt || '')).map((c) => `<span class="chip">${esc(c.dt || '—')} · ${esc(c.k)} · ${fmtQty(c.q)}箱</span>`).join('');

    let ruleBlock = '';
    const scenarioId = kind === 'dealer' ? 'dealer_sales_policy' : 'store_sales_policy';
    const scenario = getScenario(scenarioId);
    const tierN = Math.max(1, totalN);
    const tier = computeTier(scenario, tierN);
    if (punish) {
      ruleBlock = `<div class="cr-sub">
        <div class="cr-line"><b>对应处罚档位参考</b>（${esc(scenario.label)} · 本次按年度第 ${tierN} 次计）：</div>
        <div class="cr-rule"><div><b>${esc(tier.result)}</b><small>${esc(tier.detail || '')}</small></div></div>
        ${scenario.kind === 'store' ? `<div class="cr-line" style="margin-top:6px;font-size:12px;color:var(--muted)">异地开瓶率低于 30%：${esc(tier.branches[0].result)}（${esc(tier.branches[0].detail)}）<br>异地开瓶率达到 30% 及以上：${esc(tier.branches[1].result)}（${esc(tier.branches[1].detail)}）</div>` : ''}
      </div>`;
    } else {
      ruleBlock = `<div class="cr-sub"><div class="cr-line"><b>整改处理参考</b>：按${kind === 'dealer' ? '经销商规劝整改' : '门店规劝整改 / 限期整改'}执行；本次记录纳入年度累计，触发 3 次或 5 箱后下一次按处罚文件处理。</div></div>`;
    }

    const html = `<div class="calc-result">
      <div class="cr-head">
        <span class="cr-title">${escName} · ${roleName} · ${esc(scopeName)}</span>
        <span class="cr-verdict ${punish ? 'verdict-punish' : 'verdict-fix'}">${punish ? '按处罚文件处理' : '按整改处理'}</span>
      </div>
      <div class="cr-body">
        <div class="cr-figures">${figs}</div>
        <div class="cr-line">${condCount}；${condQty}。</div>
        ${verdictLine}
        ${histDates ? `<div class="cr-sub"><div class="cr-line"><b>本年度已登记记录</b>（${fmtInt(n0)} 条）：</div><div class="cr-pill-list">${histDates}</div></div>` : `<div class="cr-line" style="color:var(--muted);margin-top:6px">本年度该事业部暂无已登记记录，本次为第 1 次。</div>`}
        ${ruleBlock}
        <div class="cr-tip">判定口径：同一经销商 / 门店、同一事业部或产品线、自然年度累计；处罚、整改、规劝记录均计入累计。结果仅作制度辅助，请结合证据与审批。</div>
      </div>
    </div>`;
    const slot = $('#c-result');
    slot.innerHTML = html;
    slot.dataset.done = '1';
  }

  function toggleRate() {
    const scenario = getScenario($('#r-scenario').value);
    $('#r-rate-wrap').hidden = !scenario || scenario.kind !== 'store';
  }

  function runScenarioCalc() {
    if (!state.yearData) return;
    const scenario = getScenario($('#r-scenario').value);
    if (!scenario) return;
    const n = Math.max(1, Math.floor(Number($('#r-count').value) || 1));
    const rateEl = $('input[name="r-rate"]:checked');
    const rate = rateEl ? rateEl.value : 'below';
    const tier = computeTier(scenario, n, rate);

    let tableRows = '';
    if (scenario.kind === 'store') {
      tableRows = scenario.rules.map((r) => `<tr class="${r.count === Math.min(n, scenario.rules.length) ? 'is-current' : ''}">
        <td>第 ${r.count} 次</td>
        <td><div class="s-res">低于30%：${esc(r.below30)}</div><div class="s-res">达到30%：${esc(r.atLeast30)}</div></td>
        <td class="s-detail">${esc(r.detailBelow || '')}${r.detailAtLeast && r.detailAtLeast !== r.detailBelow ? '；' + esc(r.detailAtLeast) : ''}</td>
      </tr>`).join('');
    } else if (scenario.kind === 'store_liability') {
      const labels = ['2–4 家次', '5–7 家次', '8 家次', '9 家次及以上'];
      const curIdx = n < 5 ? 0 : n < 8 ? 1 : n < 9 ? 2 : 3;
      tableRows = scenario.rules.map((r, i) => `<tr class="${i === curIdx && n >= 2 ? 'is-current' : ''}">
        <td>${labels[i] || r.count + ' 家次'}</td><td class="s-res">${esc(r.result)}</td><td class="s-detail">${esc(r.detail || '')}</td>
      </tr>`).join('');
    } else {
      tableRows = scenario.rules.map((r, i) => {
        const isCur = i === Math.min(n, scenario.rules.length) - 1;
        return `<tr class="${isCur ? 'is-current' : ''}"><td>第 ${r.count} 次</td><td class="s-res">${esc(r.result)}</td><td class="s-detail">${esc(r.detail || '')}</td></tr>`;
      }).join('');
    }

    const verdictText = scenario.kind === 'store'
      ? `${tier.result}（${rate === 'atleast' ? '开瓶率≥30%' : '开瓶率<30%'}）`
      : tier.result;
    const notes = (scenario.notes || []).map((t) => `<li>${esc(t)}</li>`).join('');
    const html = `<div class="calc-result">
      <div class="cr-head">
        <span class="cr-title">${esc(scenario.label)} · ${esc(tier.title)}</span>
        <span class="cr-verdict verdict-tier">${esc(verdictText)}</span>
      </div>
      <div class="cr-body">
        <div class="cr-line">${esc(tier.detail || '')}</div>
        ${tier.note ? `<div class="cr-line" style="color:var(--amber);margin-top:6px">${esc(tier.note)}</div>` : ''}
        ${scenario.kind === 'store' ? `<div class="cr-line" style="margin-top:8px"><b>两种开瓶率口径：</b><br>异地开瓶率低于 30% → ${esc(tier.branches[0].result)}（${esc(tier.branches[0].detail)}）<br>异地开瓶率达到 30% 及以上 → ${esc(tier.branches[1].result)}（${esc(tier.branches[1].detail)}）</div>` : ''}
        <table class="rr-table" style="margin-top:10px"><thead><tr><th>次数</th><th>处理结果</th><th>适用说明</th></tr></thead><tbody>${tableRows}</tbody></table>
        ${notes ? `<ul class="rr-notes">${notes}</ul>` : ''}
        <div class="cr-tip">依据《倒窜货管理办法》（${esc(state.meta.policy.documentNumber)}）；结果仅作制度辅助，最终以审批文件为准。</div>
      </div>
    </div>`;
    const slot = $('#r-result');
    slot.innerHTML = html;
    slot.dataset.done = '1';
  }

  /* ---------------- 制度依据 ---------------- */
  function scenarioTable(scenario) {
    if (scenario.kind === 'store') {
      return `<table class="srule-table"><thead><tr><th>次数</th><th>处理结果</th><th>适用说明</th></tr></thead><tbody>
        ${scenario.rules.map((r) => `<tr>
          <td>第 ${r.count} 次</td>
          <td><div class="s-res">异地开瓶率 &lt;30%：${esc(r.below30)}</div><div class="s-res">异地开瓶率 ≥30%：${esc(r.atLeast30)}</div></td>
          <td class="s-detail">低于 30%：${esc(r.detailBelow || '—')}<br>达到 30%：${esc(r.detailAtLeast || '—')}</td>
        </tr>`).join('')}</tbody></table>`;
    }
    if (scenario.kind === 'store_liability') {
      const labels = ['2–4 家次', '5–7 家次', '8 家次', '9 家次及以上'];
      return `<table class="srule-table"><thead><tr><th>年度家次</th><th>处理结果</th><th>适用说明</th></tr></thead><tbody>
        ${scenario.rules.map((r, i) => `<tr><td>${labels[i] || r.count + ' 家次'}</td><td class="s-res">${esc(r.result)}</td><td class="s-detail">${esc(r.detail || '—')}</td></tr>`).join('')}</tbody></table>`;
    }
    return `<table class="srule-table"><thead><tr><th>次数</th><th>处理结果</th><th>适用说明</th></tr></thead><tbody>
      ${scenario.rules.map((r) => `<tr><td>第 ${r.count} 次</td><td class="s-res">${esc(r.result)}</td><td class="s-detail">${esc(r.detail || '—')}</td></tr>`).join('')}</tbody></table>`;
  }

  function renderPolicy() {
    const policy = state.meta.policy;
    const html = [];
    html.push(`<div class="policy-hero">
      <h2>《${esc(policy.name)}》</h2>
      <div class="doc-no">文号：${esc(policy.documentNumber)} · 施行日期：${esc(policy.effectiveDate || '—')}</div>
      <p>本页台账与处罚档位推算依据上述管理办法整理，覆盖经销商、签约门店、业务员、大区经理及用户工程 / BC 联动费用支持类倒窜货场景。推算结果仅作为制度辅助，最终处理以正式审批文件为准。</p>
    </div>`);
    html.push(`<div class="policy-note-grid">
      <div class="policy-note"><h3>年度累计认定（第七条）</h3><p>年度内在不同区域发现溯源为同一经分销商或终端门店倒窜货，数量达到 <b>3 次及以上</b>，或累计倒窜货数量达到 <b>5 箱及以上</b>的，认定违反倒窜货管理规定，按处罚文件处理；未达到的按整改处理。</p></div>
      <div class="policy-note"><h3>累计口径</h3><p>累计次数与箱数按<b>自然年度</b>、按<b>事业部 / 产品线</b>独立核算；同一经销商负责人相同但分属不同事业部、不同产品线的，不合并累计。同一主体更换商号的，历史记录归入当前商号，并在记录中保留原登记商号。</p></div>
      <div class="policy-note"><h3>台账口径</h3><p>窜货门店栏为“/”的，按<b>经销商自销倒窜货</b>处理，不生成门店对象；用户工程 / BC 联动费用酒（赠送、品鉴）归入<b>专项倒窜货</b>，不作为普通门店对象累计。</p></div>
    </div>`);
    policy.scenarios.forEach((s) => {
      html.push(`<div class="scenario-card">
        <div class="scenario-head">
          <h3>${esc(s.label)}</h3>
          <span class="role-tags">${(s.roles || []).map((r) => `<span class="badge badge-soft">${esc(roleLabel(r))}</span>`).join('')}</span>
        </div>
        <div class="scenario-body">
          ${scenarioTable(s)}
          ${s.notes && s.notes.length ? `<ul class="scenario-notes">${s.notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>` : ''}
        </div>
      </div>`);
    });
    $('#policy-content').innerHTML = html.join('');
  }

  /* ---------------- 事件绑定 ---------------- */
  function bindEvents() {
    // 登录
    $('#login-form').addEventListener('submit', (e) => {
      e.preventDefault();
      const pw = $('#login-password').value;
      if (!pw) { $('#login-error').textContent = '请输入查阅密码'; return; }
      tryUnlock(pw, false);
    });
    $('#lock-btn').addEventListener('click', lockApp);

    // 年度
    $('#year-switch').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-year]');
      if (!btn || !state.payload) return;
      const y = btn.dataset.year;
      if (String(y) === String(state.year)) return;
      closeDrawer();
      prepareYear(y);
      state.page = 1; state.peoplePage = 1; state.openCase = null; state.tab = 'cases';
      state.filters = { company: '', unit: '', kind: '', role: '', personKey: '', special: '', q: '' };
      state.peopleFilters = { role: '', unit: '', q: '', sort: 'count' };
      $('#f-q').value = ''; $('#p-q').value = '';
      if (state.yearData) syncCaseControls();
      renderAll();
    });

    // 标签页
    $('#tabs').addEventListener('click', (e) => {
      const btn = e.target.closest('.tab');
      if (btn) switchTab(btn.dataset.tab);
    });

    // 案件筛选控件
    const onCaseFilterChange = (refreshPeople) => {
      const f = state.filters;
      f.company = $('#f-company').value;
      f.unit = $('#f-unit-wrap').hidden ? '' : $('#f-unit').value;
      f.role = $('#f-role').value;
      f.special = $('#f-special').value;
      f.kind = state.filters.kind;
      // person 可能因角色变化失效
      const sel = $('#f-person');
      f.personKey = sel && Array.prototype.some.call(sel.options, (o) => o.value === sel.value) ? sel.value : '';
      state.page = 1; state.openCase = null;
      if (refreshPeople) refreshPersonOptions();
      renderCases();
    };
    $('#f-company').addEventListener('change', () => {
      // 公司变化 → 重建事业部下拉
      state.filters.company = $('#f-company').value;
      state.filters.unit = '';
      syncCaseControls();
      state.page = 1; state.openCase = null;
      renderCases();
    });
    $('#f-unit').addEventListener('change', () => onCaseFilterChange(true));
    $('#f-role').addEventListener('change', () => {
      state.filters.role = $('#f-role').value;
      state.filters.personKey = '';
      refreshPersonOptions();
      state.page = 1; state.openCase = null;
      renderCases();
    });
    $('#f-person').addEventListener('change', () => {
      state.filters.personKey = $('#f-person').value;
      state.page = 1; state.openCase = null;
      renderCases();
    });
    $('#f-special').addEventListener('change', () => onCaseFilterChange(true));
    let qTimer = null;
    $('#f-q').addEventListener('input', () => {
      clearTimeout(qTimer);
      qTimer = setTimeout(() => {
        state.filters.q = $('#f-q').value;
        state.page = 1; state.openCase = null;
        renderCases();
      }, 160);
    });
    $('#f-kind').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-val]');
      if (!btn) return;
      state.filters.kind = btn.dataset.val;
      state.page = 1; state.openCase = null;
      renderCases();
    });
    $('#f-reset').addEventListener('click', () => {
      state.filters = { company: '', unit: '', kind: '', role: '', personKey: '', special: '', q: '' };
      state.page = 1; state.openCase = null;
      syncCaseControls();
      renderCases();
    });

    // 案件列表点击
    $('#cases-list').addEventListener('click', (e) => {
      const link = e.target.closest('.person-link');
      if (link) {
        e.stopPropagation();
        openPerson(link.dataset.pkey);
        return;
      }
      const row = e.target.closest('tr.row-main');
      if (!row) return;
      const i = Number(row.dataset.i);
      state.openCase = state.openCase === i ? null : i;
      renderCases();
    });

    // 对象筛选
    $('#p-role').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-val]');
      if (!btn) return;
      state.peopleFilters.role = btn.dataset.val;
      state.peoplePage = 1;
      renderPeople();
    });
    $('#p-unit').addEventListener('change', () => {
      state.peopleFilters.unit = $('#p-unit').value;
      state.peoplePage = 1;
      renderPeople();
    });
    let pqTimer = null;
    $('#p-q').addEventListener('input', () => {
      clearTimeout(pqTimer);
      pqTimer = setTimeout(() => {
        state.peopleFilters.q = $('#p-q').value;
        state.peoplePage = 1;
        renderPeople();
      }, 160);
    });
    $('#p-sort').addEventListener('change', () => {
      state.peopleFilters.sort = $('#p-sort').value;
      state.peoplePage = 1;
      renderPeople();
    });
    $('#people-list').addEventListener('click', (e) => {
      const row = e.target.closest('tr[data-pkey]');
      if (row) openPerson(row.dataset.pkey);
    });

    // 抽屉
    $('#d-close').addEventListener('click', closeDrawer);
    $('#drawer-mask').addEventListener('click', closeDrawer);
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeDrawer(); });
    $('#drawer-body').addEventListener('change', (e) => {
      if (e.target.id === 'rec-scenario') updateDrawerRec();
      if (e.target.id === 'rec-unit') {
        const p = state.drawerPerson;
        const u = e.target.value;
        if (p && p.byUnit[u]) $('#rec-count').value = p.byUnit[u].n;
        updateDrawerRec();
      }
      if (e.target.id === 'rec-count') updateDrawerRec();
    });
    $('#drawer-body').addEventListener('input', (e) => {
      if (e.target.id === 'rec-count') updateDrawerRec();
    });
    $('#drawer-body').addEventListener('click', (e) => {
      const jump = e.target.closest('[data-jump]');
      if (!jump) return;
      const i = Number(jump.dataset.jump);
      const p = state.drawerPerson;
      closeDrawer();
      if (!p) return;
      state.tab = 'cases';
      state.filters = { company: '', unit: '', kind: '', role: p.r, personKey: p.key, special: '', q: '' };
      state.openCase = i;
      syncCaseControls();
      const { baseNoKind } = collectCaseFilters();
      const list = baseNoKind;
      const idx = list.findIndex((c) => c.i === i);
      state.page = idx >= 0 ? Math.floor(idx / PAGE_CASES) + 1 : 1;
      renderCases();
      renderTabs(); renderTabVisibility();
      window.scrollTo({ top: 0, behavior: 'smooth' });
    });

    // 计算器
    $('#c-kind').addEventListener('change', () => {
      fillCalcPersonOptions();
      updateCalcPersonState();
    });
    $('#c-person').addEventListener('change', updateCalcPersonState);
    $('#c-run').addEventListener('click', runRecognition);
    $('#r-scenario').addEventListener('change', () => { toggleRate(); runScenarioCalc(); });
    $('#r-run').addEventListener('click', runScenarioCalc);
    $('#r-count').addEventListener('keydown', (e) => { if (e.key === 'Enter') runScenarioCalc(); });
    $$('input[name="r-rate"]').forEach((el) => el.addEventListener('change', runScenarioCalc));

    // 标签页与年度重置时需保持控件一致
    $('#c-person').addEventListener('focus', () => { /* placeholder */ });
  }

  /* ---------------- 启动 ---------------- */
  function boot() {
    bindEvents();
    renderYearSwitch();
    let saved = '';
    try { saved = sessionStorage.getItem('dc_pw') || ''; } catch (e) { saved = ''; }
    if (saved) tryUnlock(saved, true);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
