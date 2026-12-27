/* 倒窜货处理台账 · 前端逻辑（无依赖 pako 除外） */
(function () {
  'use strict';

  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.prototype.slice.call((root || document).querySelectorAll(sel));
  const ROLE_ORDER = ['dealer', 'store', 'salesperson', 'regional_manager'];
  const PAGE_CASES = 20;
  const PAGE_PEOPLE = 30;
  const V_ROLE_ORDER = ['dealer', 'salesperson', 'management', 'executive', 'other'];
  const LEVEL_LABELS = { 1: '通报批评', 2: '书面警告', 3: '降职（级）、降薪', 4: '辞退' };
  const PAGE_VCASES = 15;
  const PAGE_VPEOPLE = 30;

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
    envs: {},
    decrypting: false,
    ledger: null,
    vPayload: null, vMeta: null, vYear: null, vYearData: null,
    vCases: [], vPeople: [], vPersonById: new Map(), vCaseById: new Map(),
    vTab: 'cases',
    vFilters: { company: '', role: '', level: '', q: '' },
    vPage: 1, vOpenCase: null,
    vPeopleFilters: { role: '', level: '', q: '', sort: 'count' },
    vPeoplePage: 1,
    vDrawerPerson: null,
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
  const kindClass = (k) => ({ '处罚': 'badge-k1', '整改': 'badge-k2', '规劝': 'badge-k3', '清收': 'badge-k4' }[k] || 'badge-soft');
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
  async function deriveAesKey(passphrase, saltBytes, iterations) {
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']
    );
  }

  async function decodeEnv(env, account, password) {
    if (!window.crypto || !window.crypto.subtle) throw new Error('no-crypto');
    let key, ivBytes, ctBytes;
    if (env && env.wrap) {
      // v4：多账号，账号密码解开该账号包裹的数据密钥，再用数据密钥解正文
      const w = account && Object.prototype.hasOwnProperty.call(env.wrap, account) ? env.wrap[account] : null;
      if (!w) throw new Error('bad-password');
      const wrapKey = await deriveAesKey(password, b64ToBytes(w.salt), env.iter);
      let dk;
      try {
        dk = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64ToBytes(w.iv) }, wrapKey, b64ToBytes(w.data));
      } catch (err) {
        throw new Error('bad-password');
      }
      key = await crypto.subtle.importKey('raw', dk, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      ivBytes = b64ToBytes(env.iv);
      ctBytes = b64ToBytes(env.data);
    } else {
      // v3：单密码（兼容旧数据）
      key = await deriveAesKey(password, b64ToBytes(env.salt), env.iter);
      ivBytes = b64ToBytes(env.iv);
      ctBytes = b64ToBytes(env.data);
    }
    let plainBuf;
    try {
      plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: ivBytes }, key, ctBytes);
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

  async function loadEnv(name) {
    state.envs = state.envs || {};
    if (state.envs[name]) return state.envs[name];
    const res = await fetch(name, { cache: 'no-store' });
    if (!res.ok) throw new Error('network');
    state.envs[name] = await res.json();
    return state.envs[name];
  }

  async function tryUnlock(rawAccount, rawPassword, silent) {
    if (state.decrypting) return;
    state.decrypting = true;
    // 账号、密码统一去空白 + 转大写：密码字母不分大小写
    const account = String(rawAccount || '').trim().toUpperCase();
    const password = String(rawPassword || '').trim().toUpperCase();
    const btn = $('#login-submit');
    const errEl = $('#login-error');
    const setLoading = (on) => {
      if (btn) { btn.disabled = on; btn.textContent = on ? '正在解密…' : '进入台账'; }
    };
    if (!silent) errEl.textContent = '';
    setLoading(true);
    try {
      const [env, vEnv] = await Promise.all([loadEnv('data.enc'), loadEnv('violation.enc')]);
      const [payload, vPayload] = await Promise.all([decodeEnv(env, account, password), decodeEnv(vEnv, account, password)]);
      initPayload(payload);
      initViolationPayload(vPayload);
      try { localStorage.setItem('dc_data_year', String(payload.meta.year || '')); } catch (e) { /* ignore */ }
      renderYearLabels();
      try { sessionStorage.setItem('dc_acc', account); sessionStorage.setItem('dc_pw', password); } catch (e) { /* ignore */ }
      enterChooser();
    } catch (err) {
      state.decrypting = false;
      setLoading(false);
      let msg = '账号或密码不正确，请重新输入';
      if (err && err.message === 'network') msg = '台账数据加载失败，请检查网络后重试';
      else if (err && (err.message === 'no-crypto' || err.message === 'no-gzip')) msg = '当前浏览器版本不支持加密模块，请用系统浏览器（Safari / Chrome）打开';
      if (silent) { try { sessionStorage.removeItem('dc_acc'); sessionStorage.removeItem('dc_pw'); } catch (e) {} return; }
      errEl.textContent = msg;
      const input = $('#login-password');
      if (input) { input.focus(); input.select(); }
      return;
    }
    state.decrypting = false;
    setLoading(false);
  }

  /* ---------------- 台账选择 ---------------- */
  function activeMeta() { return state.ledger === 'violation' ? state.vMeta : state.meta; }
  function activeYear() { return state.ledger === 'violation' ? state.vYear : state.year; }

  function dataYearLabel(meta) {
    const y = meta && meta.year ? String(meta.year) : '';
    return y ? `${y} 年度` : '';
  }
  function savedDataYear() {
    try {
      const y = localStorage.getItem('dc_data_year');
      return y && /^\d{4}$/.test(y) ? y : '';
    } catch (e) { return ''; }
  }
  function renderYearLabels() {
    const vTag = $('#choose-violation-year');
    if (vTag && state.vPayload && state.vMeta) vTag.textContent = dataYearLabel(state.vMeta) || vTag.textContent;
    const cTag = $('#choose-cross-year');
    if (cTag && state.payload && state.meta) cTag.textContent = dataYearLabel(state.meta) || cTag.textContent;
    const lTag = $('#login-year-tag');
    if (lTag) {
      const y = (state.meta && state.meta.year) || savedDataYear() || String(new Date().getFullYear());
      lTag.textContent = `${y} 年度`;
    }
  }

  function renderChooser() {
    renderYearLabels();
    const vStats = state.vPayload && state.vPayload.years ? (state.vPayload.years[String(state.vMeta.year)] || {}).stats : null;
    const cStats = state.payload && state.payload.years ? (state.payload.years[String(state.meta.year)] || {}).stats : null;
    const vEl = $('#choose-violation-stats');
    if (vEl) {
      const items = vStats && vStats.cases ? [
        { v: fmtInt(vStats.cases), u: '件', l: '案件处理文书' },
        { v: fmtInt(vStats.people), u: '人', l: '涉及人员' },
        { v: fmtInt(vStats.byLevel ? (vStats.byLevel['1'] || 0) + (vStats.byLevel['2'] || 0) + (vStats.byLevel['3'] || 0) + (vStats.byLevel['4'] || 0) : 0), u: '人次', l: '纪律处分' },
      ] : [{ v: '—', u: '', l: '案件' }, { v: '—', u: '', l: '涉及人员' }, { v: '—', u: '', l: '纪律处分' }];
      vEl.innerHTML = items.map((it) => `<div class="lc-stat"><b>${it.v}<span style="font-size:11px;font-weight:400;color:inherit;opacity:.7"> ${it.u}</span></b><span>${esc(it.l)}</span></div>`).join('');
    }
    const cEl = $('#choose-cross-stats');
    if (cEl) {
      const items = cStats && cStats.cases ? [
        { v: fmtInt(cStats.cases), u: '条', l: '处理记录' },
        { v: fmtQty(cStats.quantity), u: '箱', l: '累计窜货数量' },
        { v: fmtInt(cStats.dealers), u: '家', l: '涉及经销商' },
      ] : [{ v: '—', u: '', l: '处理记录' }, { v: '—', u: '', l: '累计窜货数量' }, { v: '—', u: '', l: '涉及经销商' }];
      cEl.innerHTML = items.map((it) => `<div class="lc-stat"><b>${it.v}<span style="font-size:11px;font-weight:400;color:inherit;opacity:.7"> ${it.u}</span></b><span>${esc(it.l)}</span></div>`).join('');
    }
  }

  function enterChooser() {
    closeDrawer();
    state.ledger = null;
    $('#login-view').hidden = true;
    $('#app-view').hidden = true;
    $('#chooser-view').hidden = false;
    renderYearSwitch();
    renderChooser();
    window.scrollTo(0, 0);
  }

  function enterLedger(name) {
    if (name === 'violation' && !state.vPayload) name = 'cross';
    if (name === 'cross' && !state.payload) name = 'violation';
    state.ledger = name;
    $('#chooser-view').hidden = true;
    $('#app-view').hidden = false;
    window.scrollTo(0, 0);
    if (name === 'violation') {
      prepareViolationYear(state.vPayload.meta.year);
      state.vTab = 'cases';
      resetVFilters();
      renderViolationAll();
    } else {
      renderAll();
    }
  }

  function enterApp() {
    $('#login-view').hidden = true;
    $('#chooser-view').hidden = true;
    $('#app-view').hidden = false;
    window.scrollTo(0, 0);
    renderAll();
  }

  function resetCrossState() {
    state.payload = null; state.meta = null; state.year = null; state.yearData = null;
    state.cases = []; state.people = []; state.personByKey = new Map();
    state.tab = 'cases'; state.openCase = null; state.page = 1;
    state.filters = { company: '', unit: '', kind: '', role: '', personKey: '', special: '', q: '' };
    state.peopleFilters = { role: '', unit: '', q: '', sort: 'count' }; state.peoplePage = 1;
  }
  function resetViolationState() {
    state.vPayload = null; state.vMeta = null; state.vYear = null; state.vYearData = null;
    state.vCases = []; state.vPeople = []; state.vPersonById = new Map(); state.vCaseById = new Map();
    state.vTab = 'cases'; state.vPage = 1; state.vOpenCase = null; state.vPeoplePage = 1; state.vDrawerPerson = null;
    state.vFilters = { company: '', role: '', level: '', q: '' };
    state.vPeopleFilters = { role: '', level: '', q: '', sort: 'count' };
  }

  function lockApp() {
    try { sessionStorage.removeItem('dc_acc'); sessionStorage.removeItem('dc_pw'); } catch (e) {}
    closeDrawer();
    resetCrossState();
    resetViolationState();
    state.ledger = null;
    $('#app-view').hidden = true;
    $('#chooser-view').hidden = true;
    $('#login-view').hidden = false;
    const acc = $('#login-account');
    if (acc) acc.value = '';
    const pw = $('#login-password');
    if (pw) pw.value = '';
    if (acc) acc.focus();
    $('#login-error').textContent = '';
    renderYearSwitch();
    renderYearLabels();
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
        const u = p.byUnit[c.unit] || (p.byUnit[c.unit] = { n: 0, qty: 0, kinds: { '处罚': 0, '整改': 0, '规劝': 0, '清收': 0 }, special: 0 });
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
    if (!wrap) return;
    const inApp = !!(state.ledger && !$('#app-view').hidden);
    const meta = inApp ? activeMeta() : null;
    if (!meta) { wrap.innerHTML = ''; return; }
    const years = meta.years || [meta.year];
    const cur = activeYear();
    wrap.innerHTML = years.map((y) => `<button type="button" data-year="${y}" class="${String(y) === String(cur) ? 'is-active' : ''}">${y} 年</button>`).join('');
  }

  function renderHero() {
    if (state.ledger === 'violation') { renderViolationHero(); return; }
    const meta = state.meta;
    const stats = currentStats();
    const y = state.year || (meta && meta.year) || '';
    $('#hero-eyebrow').textContent = `${y} 年度 · 管理台账`;
    $('#hero-title').textContent = '倒窜货处理总览';
    if (meta) {
      const histNote = meta.historicalSource && !['2026', '2027'].includes(String(y))
        ? '<br>历史年度口径：原表单位为瓶，按 4 瓶/箱折算'
        : '';
      $('#hero-meta').innerHTML = `依据《倒窜货管理办法》${esc(meta.policy.documentNumber)} · 更新 ${esc(fmtDateTime(meta.generatedAt))}${histNote}`;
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
      footer.textContent = `${meta.org} ${meta.dept} · ${meta.ledger} · 更新 ${fmtDateTime(meta.generatedAt)}`;
    }
  }

  function hideViolationUi() {
    const vt = $('#v-tabs');
    if (vt) { vt.hidden = true; vt.style.display = 'none'; }
    const ve = $('#v-year-empty');
    if (ve) ve.hidden = true;
    ['v-tab-cases', 'v-tab-people', 'v-tab-calc', 'v-tab-policy'].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.hidden = true;
    });
  }

  function renderAll() {
    renderYearSwitch();
    renderHero();
    renderTabs();
    hideViolationUi();
    if (!state.yearData) { renderEmptyYear(); return; }
    $('#year-empty').hidden = true;
    $('#year-empty').style.display = '';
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
    $('#year-empty').style.display = '';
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
    const arr = Array.from(counts.keys()).sort((a, b) => a.localeCompare(b, 'zh-CN'));
    let html = `<option value="">全部对象</option>`;
    if (f.role) {
      arr.forEach((key) => {
        html += `<option value="${esc(key)}">${esc(splitKey(key)[1])}</option>`;
      });
    } else {
      ROLE_ORDER.forEach((role) => {
        const rows = arr.filter((k) => splitKey(k)[0] === role);
        if (!rows.length) return;
        html += `<optgroup label="${esc(roleLabel(role))}">`;
        rows.forEach((key) => {
          html += `<option value="${esc(key)}">${esc(splitKey(key)[1])}</option>`;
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
    const histYear = baseNoKind.length > 0 && baseNoKind.every((c) => c.h);
    const kinds = histYear ? [
      { val: '', label: '全部类型', count: baseNoKind.length },
      { val: '登记', label: '历史登记', count: baseNoKind.length },
    ] : [
      { val: '', label: '全部类型', count: baseNoKind.length },
      { val: '处罚', label: '处罚', count: baseNoKind.filter((c) => c.k === '处罚').length },
      { val: '整改', label: '整改', count: baseNoKind.filter((c) => c.k === '整改').length },
      { val: '规劝', label: '规劝', count: baseNoKind.filter((c) => c.k === '规劝').length },
      { val: '清收', label: '清收', count: baseNoKind.filter((c) => c.k === '清收').length },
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
        <div class="no">${c.h ? esc((state.year || '') + '年登记') : esc(c.no || '文号未识别')}</div>
        <div class="dt">${c.h ? esc('原表第 ' + (c.sq || '—') + ' 行') : esc(c.dt || '日期未登记')} <span class="m-only">${kindBadge(c.k)}</span></div>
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
      ['发文日期', c.h ? '—（历史登记无发文日期）' : (c.dt || '—')], ['发文文号', c.h ? '—（历史登记无文号）' : (c.no || '—')],
      ['窜货源区域', c.sr || '—'], ['被窜货区域', c.tr || '—'],
      ['经销商', c.dn || '未登记'], ['经销商负责人', c.on || '—'],
      ['窜货门店', c.sn || (c.self ? '经销商自销（无下线门店）' : '—')], ['门店类型', c.st && c.st !== '/' ? c.st : '—'],
      ['窜货数量', `${fmtQty(c.q)} 箱${c.ob ? `（原表 ${fmtQty(c.ob)} 瓶，按 4 瓶/箱折算）` : ''}`], ['专项类型', c.spt ? `${c.spt}${c.sps ? ' · ' + c.sps : ''}${c.spr ? ' · ' + c.spr : ''}` : '—'],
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
    unitSel.innerHTML = `<option value="">全部事业部</option>` + units.map((u) => `<option value="${esc(u)}">${esc(u)}</option>`).join('');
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
        if (k['清收']) kinds.push(`清收 ${k['清收']}`);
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
      <div class="tl-top">${c.h ? esc((state.year || '历史') + '年登记 · 第' + (c.sq || '—') + '行') : esc(c.dt || '日期未登记')} ${kindBadge(c.k)} <span class="chip">${esc(c.bu || c.cu || '未分事业部')}</span><span>${esc(c.no || '')}</span></div>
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
  // 被窜货（发现）区域：取 tr 的大区段，如“徽成大区/礼县”→ 徽成大区
  function caseRegion(c) {
    const t = String((c && c.tr) || '').trim();
    return t ? (t.split('/')[0].trim() || t) : '';
  }
  function regionOptions() {
    const set = new Set();
    const years = (state.payload && state.payload.years) || {};
    Object.keys(years).forEach((y) => {
      ((years[y] && years[y].cases) || []).forEach((c) => { const r = caseRegion(c); if (r) set.add(r); });
    });
    if (!set.size) state.cases.forEach((c) => { const r = caseRegion(c); if (r) set.add(r); });
    return Array.from(set).sort((a, b) => a.localeCompare(b, 'zh-CN'));
  }
  function fillCalcRegionOptions() {
    const sel = $('#c-region');
    if (!sel) return;
    const cur = sel.value;
    const regions = regionOptions();
    sel.innerHTML = `<option value="">— 请选择本次发现区域 —</option>` + regions.map((r) => `<option value="${esc(r)}">${esc(r)}</option>`).join('');
    if (cur && regions.indexOf(cur) !== -1) sel.value = cur;
  }
  function companyOptions() {
    const set = new Set();
    const years = (state.payload && state.payload.years) || {};
    Object.keys(years).forEach((y) => {
      ((years[y] && years[y].cases) || []).forEach((c) => { if (c.co) set.add(c.co); });
    });
    const preferred = ['省内销售公司', '西安销售公司', '银川销售公司', '青海销售公司', '其他公司'];
    return Array.from(set).sort((a, b) => {
      const ia = preferred.indexOf(a), ib = preferred.indexOf(b);
      if (ia !== -1 || ib !== -1) return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
      return a.localeCompare(b, 'zh-CN');
    });
  }
  function unitsForCompany(company) {
    const set = new Set();
    const years = (state.payload && state.payload.years) || {};
    Object.keys(years).forEach((y) => {
      ((years[y] && years[y].cases) || []).forEach((c) => {
        if (!company || c.co === company) set.add(unitOf(c));
      });
    });
    if (!set.size) set.add('未分事业部');
    const preferred = ['年份产品事业部', '柔和产品事业部', '星级产品事业部', '能量产品事业部', '金奖事业部'];
    return Array.from(set).sort((a, b) => {
      const ia = preferred.indexOf(a), ib = preferred.indexOf(b);
      if (ia !== -1 || ib !== -1) return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
      return a.localeCompare(b, 'zh-CN');
    });
  }
  function fillCalcCompanyOptions() {
    const sel = $('#c-company');
    if (!sel) return;
    const cur = sel.value;
    const list = companyOptions();
    sel.innerHTML = `<option value="">— 请选择销售公司 —</option>` + list.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
    if (cur && list.indexOf(cur) !== -1) sel.value = cur;
  }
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
    const company = $('#c-company') ? $('#c-company').value : '';
    const units = unitsForCompany(company);
    const cur = sel.value;
    sel.innerHTML = units.map((u) => `<option value="${esc(u)}">${esc(u)}</option>`).join('');
    if (units.indexOf(cur) !== -1) sel.value = cur;
  }

  function renderCalcInit() {
    fillCalcKindOptions();
    fillCalcPersonOptions();
    fillCalcCompanyOptions();
    fillCalcUnitOptions();
    fillCalcRegionOptions();
    if ($('#c-qty').value === '') $('#c-qty').value = '2';
    // 场景推算
    const scenarioSel = $('#r-scenario');
    const policy = state.meta.policy;
    const cur = scenarioSel.value;
    scenarioSel.innerHTML = policy.scenarios.map((s) => `<option value="${esc(s.id)}">${esc(s.label)}</option>`).join('');
    if (cur && getScenario(cur)) scenarioSel.value = cur;
    toggleRate();
    if (!$('#c-result').dataset.done) $('#c-result').innerHTML = `<div class="cr-tip">选择对象、销售公司、事业部与本次发现区域后点击「开始核算」，系统将汇总本年度该对象在本公司、本事业部已有记录，按第七条区分同一区域 / 不同区域判定本次应按处罚文件还是整改处理。</div>`;
    if (!$('#r-result').dataset.done) runScenarioCalc();
    if ($('#c-result').dataset.done) runRecognition();
  }

  function updateCalcPersonState() {
    const manual = $('#c-person').value === '__manual__';
    $('#c-manual-wrap').hidden = !manual;
    if (manual) { $('#c-manual').focus(); return; }
    const p = state.personByKey.get($('#c-person').value);
    if (!p || !p.caseList.length) return;
    const compSel = $('#c-company');
    const unitSel = $('#c-unit');
    if (compSel) {
      const counts = {};
      p.caseList.forEach((c) => { if (c.co) counts[c.co] = (counts[c.co] || 0) + 1; });
      const cos = Object.keys(counts);
      if (cos.length && (!compSel.value || !counts[compSel.value])) {
        cos.sort((a, b) => counts[b] - counts[a]);
        compSel.value = cos[0];
      }
    }
    const company = compSel ? compSel.value : '';
    if (unitSel) {
      const units = unitsForCompany(company);
      const prev = unitSel.value;
      let want = units.indexOf(prev) !== -1 ? prev : '';
      if (!want) {
        const ucount = {};
        p.caseList.forEach((c) => { if ((!company || c.co === company) && c.unit) ucount[c.unit] = (ucount[c.unit] || 0) + 1; });
        const best = Object.keys(ucount).sort((a, b) => ucount[b] - ucount[a])[0];
        want = best && units.indexOf(best) !== -1 ? best : units[0];
      }
      fillCalcUnitOptions();
      if (want) unitSel.value = want;
    }
    const regionSel = $('#c-region');
    if (regionSel) {
      const unit = unitSel ? unitSel.value : '';
      const list = p.caseList.filter((c) => (!company || c.co === company) && (!unit || c.unit === unit));
      const r = caseRegion(list[0] || p.caseList[0]);
      if (r) regionSel.value = r;
    }
  }

  // 累计口径：按销售公司 × 事业部（未分事业部的公司以公司为单元）分别核算
  function personCasesForScope(p, company, unit) {
    if (!p) return [];
    return p.caseList.filter((c) => (!company || c.co === company) && (!unit || c.unit === unit));
  }

  function runRecognition() {
    if (!state.yearData) return;
    const kind = $('#c-kind').value;
    const personKey = $('#c-person').value;
    const manual = personKey === '__manual__';
    const company = $('#c-company') ? $('#c-company').value : '';
    const unit = $('#c-unit').value;
    const region = ($('#c-region') && $('#c-region').value || '').trim();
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
    if (!company) { toast('请选择销售公司'); return; }
    if (!region) { toast('请选择本次发现区域（被窜货大区）'); return; }
    const history = personCasesForScope(p, company, unit);
    const n0 = history.length;
    const q0 = history.reduce((s, c) => s + (c.q || 0), 0);
    const totalN = n0 + 1;
    const totalQ = Math.round((q0 + qty) * 100) / 100;

    // 第七条区分：① 同一区域发现 → 数量 5 箱及以上认定；② 不同区域发现 → 3 次及以上，或累计 5 箱及以上认定
    const regionStat = {};
    history.forEach((c) => {
      const r = caseRegion(c) || '未注明区域';
      const s = regionStat[r] || (regionStat[r] = { n: 0, q: 0 });
      s.n += 1; s.q = Math.round((s.q + (c.q || 0)) * 100) / 100;
    });
    if (!regionStat[region]) regionStat[region] = { n: 0, q: 0 };
    const regionKeys = Object.keys(regionStat);
    const regions = regionKeys.filter((r) => r !== '未注明区域');
    const sameRegion = regions.length <= 1;
    const tQty = totalQ >= 5;
    const tCount = totalN >= 3;
    const punish = sameRegion ? tQty : (tCount || tQty);
    const roleName = roleLabel(kind);
    const escName = esc(displayName);
    const scopeName = `${company} · ${unit || '未分事业部'}`;

    const figs = `
      <div class="cr-fig"><b>${fmtInt(n0)}</b><span>本年度已登记次数</span></div>
      <div class="cr-fig"><b>${fmtQty(q0)}</b><span>本年度已登记数量（箱）</span></div>
      <div class="cr-fig"><b>${fmtInt(totalN)}</b><span>含本次累计次数</span></div>
      <div class="cr-fig"><b>${fmtQty(totalQ)}</b><span>含本次累计数量（箱）</span></div>`;

    const condQty = `累计数量 ${fmtQty(totalQ)} 箱（门槛 5 箱）：<b>${tQty ? '已达标' : '未达标'}</b>`;
    const condCount = sameRegion
      ? `同一区域不按次数认定（3 次门槛仅适用于不同区域）`
      : `累计次数 ${totalN} 次（门槛 3 次）：<b>${tCount ? '已达标' : '未达标'}</b>`;
    const condLine = sameRegion ? condQty : `${condCount}；${condQty}`;
    const regionChips = regionKeys.map((r) => {
      const s = regionStat[r];
      const n = s.n + (r === region ? 1 : 0);
      const q = Math.round((s.q + (r === region ? qty : 0)) * 100) / 100;
      return `<span class="chip">${esc(r)} · ${fmtInt(n)}次 · ${fmtQty(q)}箱</span>`;
    }).join('');
    const article = sameRegion ? '第七条第1项（同一区域：数量达到 5 箱及以上认定）' : '第七条第2项（不同区域：达到 3 次及以上，或累计达到 5 箱及以上认定）';
    const regionLine = `<div class="cr-line"><b>发现区域</b>（含本次）：<b>${sameRegion ? '同一区域' : `不同区域（${regions.length} 个）`}</b> → 适用${article}</div>
      <div class="cr-pill-list" style="margin-top:4px">${regionChips}</div>`;
    let verdictLine;
    if (punish) {
      const hits = [];
      if (tQty) hits.push(`累计数量 ${fmtQty(totalQ)} 箱，达到「5 箱及以上」`);
      if (!sameRegion && tCount) hits.push(`年度累计 ${totalN} 次，达到「3 次及以上」`);
      verdictLine = `<div class="cr-line"><span class="em">认定违反倒窜货管理规定</span>（${sameRegion ? '同一区域' : '不同区域'}）：${hits.join('；')}。本次应按<b>处罚文件</b>处理。</div>`;
    } else {
      const needQ = Math.round((5 - totalQ) * 100) / 100;
      if (sameRegion) {
        verdictLine = `<div class="cr-line">尚未达到同一区域认定条件：还差 <b>${fmtQty(needQ)}</b> 箱（同一区域按数量 5 箱及以上认定）。本次按<b>整改</b>处理（规劝整改 / 限期整改），本次记录纳入年度累计；后续若在其他区域发现，改按「3 次或 5 箱」标准判定。</div>`;
      } else {
        const needN = 3 - totalN;
        verdictLine = `<div class="cr-line">尚未达到不同区域认定条件：还差 <b>${needN}</b> 次，或 <b>${fmtQty(needQ)}</b> 箱。本次按<b>整改</b>处理（规劝整改 / 限期整改），本次记录纳入年度累计。</div>`;
      }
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
      ruleBlock = `<div class="cr-sub"><div class="cr-line"><b>整改处理参考</b>：按${kind === 'dealer' ? '经销商规劝整改' : '门店规劝整改 / 限期整改'}执行；本次记录纳入年度累计，${sameRegion ? '同一区域累计数量达到 5 箱及以上' : '累计达到 3 次或 5 箱及以上'}时按处罚文件处理。</div></div>`;
    }

    const html = `<div class="calc-result">
      <div class="cr-head">
        <span class="cr-title">${escName} · ${roleName} · ${esc(scopeName)}</span>
        <span class="cr-verdict ${punish ? 'verdict-punish' : 'verdict-fix'}">${punish ? '按处罚文件处理' : '按整改处理'}</span>
      </div>
      <div class="cr-body">
        <div class="cr-figures">${figs}</div>
        <div class="cr-line">${escName} · 本次发现区域：${esc(region)}</div>
        ${regionLine}
        <div class="cr-line" style="margin-top:6px">${condLine}。</div>
        ${verdictLine}
        ${histDates ? `<div class="cr-sub"><div class="cr-line"><b>本年度已登记记录</b>（${fmtInt(n0)} 条，限 ${esc(scopeName)}）：</div><div class="cr-pill-list">${histDates}</div></div>` : `<div class="cr-line" style="color:var(--muted);margin-top:6px">本年度「${esc(scopeName)}」暂无已登记记录，本次为第 1 次。</div>`}
        ${ruleBlock}
        <div class="cr-tip">判定口径（《倒窜货管理办法》第七条）：按自然年度、<b>销售公司 × 事业部（产品线）</b>分别累计，同一经销商 / 门店跨公司、跨事业部的记录不合并计入；区域按被窜货（发现）大区判定，处罚、整改、规劝、清收记录均计入累计。① 同一区域发现，数量达到 5 箱及以上认定；② 不同区域发现，达到 3 次及以上或累计数量达到 5 箱及以上认定。结果仅作制度辅助，请结合证据与审批。</div>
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
      <div class="policy-note"><h3>年度累计认定（第七条）</h3><p>① 年度内在<b>同一区域</b>发现溯源为同一经分销商或终端门店倒窜货，数量达到 <b>5 箱及以上</b>，认定违反倒窜货管理规定，给予处罚；② 年度内在<b>不同区域</b>发现溯源为同一经分销商或终端门店倒窜货，数量达到 <b>3 次及以上</b>，或累计倒窜货数量达到 <b>5 箱及以上</b>，认定违反倒窜货管理规定，给予处罚。认定后按处罚文件处理，未达到的按整改处理。</p></div>
      <div class="policy-note"><h3>累计口径</h3><p>累计按<b>自然年度</b>、按<b>销售公司 × 事业部 / 产品线</b>分别核算：同一经销商 / 门店跨公司、跨事业部的记录不合并累计；同一经销商负责人相同但分属不同事业部、不同产品线的，不合并累计。银川、青海及其他公司未划分事业部的，以对应销售公司为一个核算单元。区域按<b>被窜货（发现）区域所属大区</b>判定：本年度同一公司、同一事业部记录（含本次）均在同一个大区为“同一区域”，涉及两个及以上大区为“不同区域”。同一主体更换商号的，历史记录归入当前商号，并在记录中保留原登记商号。</p></div>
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

  /* ================= 违规违纪处理台账 ================= */
  const vLevelLabel = (lv) => (Number(lv) === 0 ? '其他处理' : (LEVEL_LABELS[Number(lv)] || '其他处理'));
  const vBadge = (lv, label) => {
    const n = Math.max(0, Math.min(4, Number(lv) || 0));
    return `<span class="badge vb vb-${n}">${esc(label || vLevelLabel(n))}</span>`;
  };
  const vRoleLabel = (val) => {
    const opts = (state.vMeta && state.vMeta.roleOptions) || [];
    const hit = opts.find((o) => o.val === val);
    if (hit) return hit.label;
    return { dealer: '经销商', regional_manager: '大区经理', salesperson: '业务员', management: '管理人员', executive: '高管', other: '其他' }[val] || val;
  };
  const todayStr = () => {
    const d = new Date();
    const p = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
  };
  const truncate = (s, n) => {
    const t = String(s == null ? '' : s).replace(/\s+/g, ' ').trim();
    return t.length > n ? t.slice(0, n) + '…' : t;
  };
  const vMoneyHtml = (fine, comp) => {
    const bits = [];
    if (Number(fine) > 0) bits.push(`<div class="v-money"><span class="k">罚款</span>${fmtQty(fine)} 元</div>`);
    if (Number(comp) > 0) bits.push(`<div class="v-money"><span class="k">退赔</span>${fmtQty(comp)} 元</div>`);
    return bits.length ? bits.join('') : '<span class="cell-sub">—</span>';
  };
  // 重名人员按大区/县区/公司拆分：姓名显示原名，归属显示在姓名下方，不参与搜索匹配
  const vName = (x) => (x && (x.displayName || x.name)) || '';
  const vPersonRole = (p) => {
    const base = (p.roleLabels || []).join('、') || '—';
    const extras = [...((p.roleDetails || [])), ...(p.affiliation ? [p.affiliation] : [])];
    return extras.length ? `${base}（${extras.join('、')}）` : base;
  };
  const vEntryRole = (x, sep) => {
    const base = x.roleLabel || '';
    const extras = [x.roleDetail, x.affiliation].filter(Boolean);
    return extras.length ? `${base}${sep || ' · '}${extras.join('、')}` : base;
  };
  const vPersonMatchesRole = (p, role) => {
    if (!role) return true;
    // 大区经理并入管理人员筛选（不再单列一项）
    if (role === 'management') return !!p.isRegionalManager || (p.roleCategories || []).indexOf('management') !== -1;
    if (role === 'regional_manager') return !!p.isRegionalManager;
    return (p.roleCategories || []).indexOf(role) !== -1;
  };
  const vRoleFilterLabel = (r) => (r === 'management' ? '管理人员（含大区经理）' : vRoleLabel(r));

  function resetVFilters() {
    state.vFilters = { company: '', role: '', level: '', q: '' };
    state.vPage = 1;
    state.vOpenCase = null;
  }

  function initViolationPayload(payload) {
    state.vPayload = payload;
    state.vMeta = payload.meta;
    state.vYear = String(payload.meta.year);
    state.vTab = 'cases';
    resetVFilters();
    state.vPeopleFilters = { role: '', level: '', q: '', sort: 'count' };
    state.vPeoplePage = 1;
    state.vDrawerPerson = null;
  }

  function prepareViolationYear(yearStr) {
    state.vYear = String(yearStr);
    const yd = state.vPayload && state.vPayload.years ? state.vPayload.years[state.vYear] : null;
    const cases = yd && Array.isArray(yd.cases) ? yd.cases : [];
    const people = yd && Array.isArray(yd.people) ? yd.people : [];
    if (!cases.length) {
      state.vYearData = null;
      state.vCases = []; state.vPeople = [];
      state.vPersonById = new Map(); state.vPersonByName = new Map(); state.vCaseById = new Map();
      return;
    }
    state.vYearData = yd;
    state.vCases = cases;
    state.vPeople = people;

    const caseById = new Map();
    cases.forEach((c) => {
      caseById.set(c.i, c);
      c.persons = c.persons || [];
      c._hay = norm([
        c.documentNumber, c.documentName, c.company, c.issue, c.decision, c.remark || '',
        c.bu || '', c.region || '', c.area || '', c.violationKind || '', ...(c.stores || []),
        ...c.persons.map((x) => `${vName(x)} ${x.roleLabel} ${x.roleDetail || ''} ${x.result} ${x.levelLabel}`),
      ].join(' ')).toLowerCase();
      c._levels = new Set(c.persons.map((x) => Number(x.level) || 0));
      c._cats = new Set(c.persons.map((x) => x.roleCategory));
      c._rm = c.persons.some((x) => x.isRegionalManager);
    });
    state.vCaseById = caseById;

    const byId = new Map();
    const byName = new Map();
    people.forEach((p) => {
      byId.set(p.id, p);
      if (!byName.has(p.name)) byName.set(p.name, p);
      p._isDealer = (p.roleCategories || []).length > 0 && p.roleCategories.every((r) => r === 'dealer');
      p._levelSet = new Set((p.caseLabels || []).map((cl) => Number(cl.level) || 0));
      p._events = (p.caseLabels || []).map((cl) => {
        const c = caseById.get(cl.i) || null;
        const entry = c
          ? (c.persons.find((x) => x.name === p.name && Number(x.level) === Number(cl.level)) || c.persons.find((x) => x.name === p.name) || null)
          : null;
        return { i: cl.i, date: c ? c.documentDate : '', level: Number(cl.level), label: cl.label, result: entry ? entry.result : '', entry, case: c };
      }).filter((ev) => ev.case);
      p._events.sort((a, b) => (b.date || '').localeCompare(a.date || '') || b.i - a.i);
      p._disCount = p._events.filter((ev) => ev.level >= 1 && ev.level <= 4).length;
      p._hay = norm([vName(p), ...(p.roleLabels || []), ...(p.roleDetails || []), p._isDealer ? '经销商' : '', ...p._events.map((ev) => `${ev.case.documentNumber} ${ev.case.company}`)].join(' ')).toLowerCase();
    });
    state.vPersonById = byId;
    state.vPersonByName = byName;
  }

  /* ---------- 推算规则（移植自旧看板） ---------- */
  function addMonths(dateValue, months) {
    const d = new Date(`${dateValue}T00:00:00`);
    if (isNaN(d.getTime())) return dateValue;
    const day = d.getDate();
    d.setDate(1);
    d.setMonth(d.getMonth() + months);
    const dim = new Date(d.getFullYear(), d.getMonth() + 1, 0).getDate();
    d.setDate(Math.min(day, dim));
    const p = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
  }
  function retentionMonths(event) {
    if (event.level === 1) return 1;
    if (event.level === 2) return 3;
    if (event.level === 3) {
      const statement = `${event.result || ''} ${event.decision || ''}`;
      const match = statement.match(/执行期\s*(\d+)\s*个月/);
      return match ? Number(match[1]) : 3;
    }
    return null;
  }
  function calculateRecommendation(events, proposedLevel, plannedDate) {
    const sorted = events
      .filter((event) => event.date && event.date <= plannedDate)
      .slice()
      .sort((a, b) => a.date.localeCompare(b.date));
    const year = plannedDate.slice(0, 4);
    const annual = sorted.filter((event) => event.date.indexOf(year) === 0);
    const noticeCount = annual.filter((event) => event.level === 1).length;
    const warningCount = annual.filter((event) => event.level === 2).length;
    const hasDemotion = annual.some((event) => event.level === 3);
    const hasDismissal = annual.some((event) => event.level === 4);
    const latest = sorted.length ? sorted[sorted.length - 1] : null;
    const steps = [];
    let annualLevel = proposedLevel;
    let annualLabel = LEVEL_LABELS[proposedLevel];
    let retentionLevel = 0;
    let retentionLabel = '';
    let retentionEnd = null;

    if (hasDismissal) {
      return { level: 4, label: '辞退', steps: ['年度内已有辞退记录，按制度不再进入下一次处分推算；如再发生违规，由公司按制度另行处理。'], retentionEnd: null };
    }
    if (proposedLevel === 1 && noticeCount + 1 >= 3) {
      annualLevel = 2; annualLabel = '书面警告';
      steps.push(`本年度已有 ${noticeCount} 次通报批评，计入本次后达到 3 次，按第十四条升为书面警告。`);
    } else if (proposedLevel === 2 && warningCount + 1 >= 3) {
      annualLevel = 3; annualLabel = '降职（级）、降薪';
      steps.push(`本年度已有 ${warningCount} 次书面警告，计入本次后达到 3 次，按第十四条升为降职（级）、降薪。`);
    } else if (proposedLevel >= 2 && hasDemotion) {
      annualLevel = 4; annualLabel = '辞退';
      steps.push('本年度已有降职（级）、降薪处分，再次受到书面警告及以上处分，按第十四条应辞退。');
    } else {
      steps.push(`本次拟定处分按基础等级认定为${LEVEL_LABELS[proposedLevel]}。`);
    }

    if (latest) {
      const months = retentionMonths(latest);
      retentionEnd = months ? addMonths(latest.date, months) : null;
      const active = retentionEnd && plannedDate <= retentionEnd;
      if (active) {
        if (latest.level === 1) {
          if (proposedLevel === 1) {
            retentionLevel = 2; retentionLabel = '书面警告';
            steps.push(`上次通报批评保留期至 ${retentionEnd}，本次再构成通报批评，按第十五条升为书面警告。`);
          } else if (proposedLevel === 2) {
            retentionLevel = 3; retentionLabel = '降职（级）、降薪';
            steps.push(`上次通报批评保留期至 ${retentionEnd}，本次构成书面警告，按第十五条升为降职（级）、降薪。`);
          }
        } else if (latest.level === 2) {
          if (proposedLevel === 1) {
            retentionLevel = 2; retentionLabel = '书面警告，保留期延长 1 个月';
            steps.push(`上次书面警告保留期至 ${retentionEnd}，本次构成通报批评，按第十五条升为书面警告并延长保留期 1 个月。`);
          } else if (proposedLevel === 2) {
            retentionLevel = 3; retentionLabel = '降职（级）、降薪';
            steps.push(`上次书面警告保留期至 ${retentionEnd}，本次仍构成书面警告，按第十五条升为降职（级）、降薪。`);
          }
        } else if (latest.level === 3) {
          if (proposedLevel === 1) {
            retentionLevel = 3; retentionLabel = '降职（级）、降薪，保留期延长 1 个月';
            steps.push(`上次降职/降薪保留期至 ${retentionEnd}，本次构成通报批评，按第十五条延长保留期 1 个月。`);
          } else if (proposedLevel >= 2) {
            retentionLevel = 4; retentionLabel = '辞退';
            steps.push(`上次降职/降薪保留期至 ${retentionEnd}，本次构成书面警告及以上处分，按第十五条应辞退。`);
          }
        }
      } else if (retentionEnd) {
        steps.push(`上次处分保留期已于 ${retentionEnd} 届满，本次不适用保留期再犯升级。`);
      } else if (latest.level === 4) {
        steps.push('上次处分为辞退，不再计算保留期。');
      }
    } else {
      steps.push('在拟处理日期之前，未发现该员工本年度已计入的纪律处分记录。');
    }

    const finalLevel = Math.max(annualLevel, retentionLevel);
    const label = finalLevel === retentionLevel && retentionLabel ? retentionLabel : (annualLabel || LEVEL_LABELS[finalLevel]);
    steps.push('如存在主动交代、配合调查、挽回损失，或胁迫、伪造证据、团伙违规等情形，仍需按第十六条、第十七条人工复核。');
    return { level: finalLevel, label, steps, retentionEnd };
  }

  function buildRecommendationHtml(p, level, date) {
    const events = p._events
      .filter((ev) => ev.level >= 1 && ev.level <= 4 && ev.date)
      .map((ev) => ({ date: ev.date, level: ev.level, result: ev.result, decision: ev.case ? ev.case.decision : '' }));
    const rec = calculateRecommendation(events, level, date);
    const year = date.slice(0, 4);
    const annual = events.filter((ev) => ev.date.indexOf(year) === 0 && ev.date <= date);
    const n1 = annual.filter((ev) => ev.level === 1).length;
    const n2 = annual.filter((ev) => ev.level === 2).length;
    const n3 = annual.filter((ev) => ev.level === 3).length;
    const n4 = annual.filter((ev) => ev.level === 4).length;
    const baseMonths = level === 4 ? null : retentionMonths({ level, result: '', decision: '' });
    const extraMonth = /延长/.test(rec.label) ? 1 : 0;
    const newMonths = baseMonths == null ? null : baseMonths + extraMonth;
    const newEnd = newMonths == null ? null : addMonths(date, newMonths);
    const retentionLine = newMonths == null
      ? '本次为辞退，不再设处分保留期。'
      : `本次处分完成后保留期至 <b>${esc(newEnd)}</b>（按 ${newMonths} 个月计${level === 3 ? '，降职/降薪以决定书载明执行期为准' : ''}）。`;
    const priorLine = rec.retentionEnd
      ? `原处分保留期至 ${esc(rec.retentionEnd)}，拟处理日期${date <= rec.retentionEnd ? '在保留期内' : '已超出保留期'}。`
      : '';
    return `<div class="v-rec-result">
      <div class="v-rec-main"><span class="k">基准处分：${esc(LEVEL_LABELS[level])} · 拟处理日期 ${esc(date)}</span><span class="v">建议最终处分：${esc(rec.label)}</span></div>
      <div class="cr-line" style="font-size:12.5px;color:var(--ink-2);line-height:1.75">${year} 年度内已计入纪律处分：通报批评 ${n1} 次、书面警告 ${n2} 次、降职（级）/降薪 ${n3} 次${n4 ? `、辞退 ${n4} 次` : ''}。${priorLine}${retentionLine}</div>
      <ol class="v-rec-steps">${rec.steps.map((s) => `<li>${esc(s)}</li>`).join('')}</ol>
      <div class="v-rec-warn">推算依据《${esc(state.vMeta.policy.name)}》（${esc(state.vMeta.policy.documentNumber)}）第十四条、第十五条；结果为制度辅助，存在从轻、从重情形时须人工复核，最终以审批文件为准。</div>
    </div>`;
  }

  /* ---------- 头部 / 标签 / 空态 ---------- */
  function renderViolationHero() {
    const meta = state.vMeta;
    const stats = (state.vYearData && state.vYearData.stats) || null;
    const y = state.vYear || (meta && meta.year) || '';
    $('#hero-eyebrow').textContent = `${y} 年度 · 违规违纪台账`;
    $('#hero-title').textContent = '违规违纪处理总览';
    if (meta) {
      $('#hero-meta').innerHTML = `依据《${esc(meta.policy.name)}》${esc(meta.policy.documentNumber)} · 更新 ${esc(fmtDateTime(meta.generatedAt))}`;
    }
    const has = stats && Number(stats.cases) > 0;
    const items = has ? [
      { v: fmtInt(stats.cases), u: '件', l: '处理文书' },
      { v: fmtInt(stats.people), u: '人次', l: '涉及人员' },
      { v: fmtInt(stats.employees), u: '人次', l: '员工' },
      { v: fmtInt(stats.dealers), u: '家次', l: '经销商' },
      { v: fmtQty(stats.fineTotal), u: '元', l: '罚款金额' },
      { v: fmtQty(stats.compensationTotal), u: '元', l: '退赔金额' },
    ] : [
      { v: '—', u: '', l: '处理文书' }, { v: '—', u: '', l: '涉及人员' }, { v: '—', u: '', l: '员工' },
      { v: '—', u: '', l: '经销商' }, { v: '—', u: '', l: '罚款金额' }, { v: '—', u: '', l: '退赔金额' },
    ];
    $('#hero-band').innerHTML = items.map((it) => `
      <div class="band-cell">
        <div class="band-value">${it.v}${it.u ? `<small>${it.u}</small>` : ''}</div>
        <div class="band-label">${it.l}</div>
      </div>`).join('');
    const footer = $('#footer-source');
    if (footer && meta) {
      footer.textContent = `${meta.org} ${meta.dept} · ${meta.ledger} · 更新 ${fmtDateTime(meta.generatedAt)}`;
    }
  }

  function renderVTabs() {
    $$('#v-tabs .tab').forEach((b) => b.classList.toggle('is-active', b.dataset.vtab === state.vTab));
  }

  function renderViolationTabVisibility() {
    if (!state.vYearData) return;
    ['cases', 'people', 'calc', 'policy'].forEach((t) => {
      const el = document.getElementById('v-tab-' + t);
      if (el) el.hidden = t !== state.vTab;
    });
    const vt = $('#v-tabs');
    vt.hidden = false;
    vt.style.display = '';
  }

  function renderViolationAll() {
    renderYearSwitch();
    renderViolationHero();
    renderVTabs();
    $('#tabs').style.display = 'none';
    const ce = $('#year-empty');
    ce.hidden = true;
    ['tab-cases', 'tab-people', 'tab-calc', 'tab-policy'].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.hidden = true;
    });
    if (!state.vYearData) { renderVEmptyYear(); return; }
    $('#v-year-empty').hidden = true;
    syncVCaseControls();
    renderVCases();
    renderVPeople();
    renderVCalcInit();
    renderVPolicy();
    renderViolationTabVisibility();
  }

  function renderVEmptyYear() {
    const vt = $('#v-tabs');
    vt.hidden = true;
    vt.style.display = 'none';
    ['v-tab-cases', 'v-tab-people', 'v-tab-calc', 'v-tab-policy'].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.hidden = true;
    });
    $('#v-year-empty').hidden = false;
    $('#v-empty-year-tag').textContent = `${state.vYear} 年度`;
  }

  function switchVTab(tab) {
    state.vTab = tab;
    renderVTabs();
    renderViolationTabVisibility();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  /* ---------- 筛选控件 ---------- */
  function syncVCaseControls() {
    const f = state.vFilters;
    const meta = state.vMeta;
    const comp = $('#v-f-company');
    comp.innerHTML = `<option value="">全部公司</option>` + (meta.companies || []).map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
    comp.value = f.company;

    const roleSel = $('#v-f-role');
    roleSel.innerHTML = `<option value="">全部角色</option>` + V_ROLE_ORDER.map((r) => `<option value="${r}">${esc(vRoleFilterLabel(r))}</option>`).join('');
    roleSel.value = f.role;

    const levelSel = $('#v-f-level');
    levelSel.innerHTML = `<option value="">全部处分 / 处理</option>` +
      [1, 2, 3, 4].map((l) => `<option value="${l}">${esc(LEVEL_LABELS[l])}</option>`).join('') +
      `<option value="0">其他处理（免职 / 经济处理 / 经销商处理等）</option>`;
    levelSel.value = f.level;

    $('#v-f-q').value = f.q;
  }

  function syncVPeopleControls() {
    const pf = state.vPeopleFilters;
    const pLevel = $('#v-p-level');
    if (pLevel) {
      pLevel.innerHTML = `<option value="">全部处分 / 处理</option>` +
        [4, 3, 2, 1].map((l) => `<option value="${l}">${esc(LEVEL_LABELS[l])}</option>`).join('') +
        `<option value="0">其他处理</option>`;
      pLevel.value = pf.level;
    }
    const pQ = $('#v-p-q'); if (pQ) pQ.value = pf.q;
    const pSort = $('#v-p-sort'); if (pSort) pSort.value = pf.sort;
  }

  /* ---------- 案件台账 ---------- */
  function matchVCase(c, f) {
    if (f.company && c.company !== f.company) return false;
    if (f.role) {
      if (f.role === 'management') { if (!c._cats.has('management') && !c._rm) return false; }
      else if (f.role === 'regional_manager') { if (!c._rm) return false; }
      else if (!c._cats.has(f.role)) return false;
    }
    if (f.level !== '' && f.level != null) {
      if (!c._levels.has(Number(f.level))) return false;
    }
    if (f.q) {
      const q = norm(f.q);
      if (q && c._hay.indexOf(q) === -1) return false;
    }
    return true;
  }

  function renderVCases() {
    if (!state.vYearData) return;
    const f = state.vFilters;
    const list = state.vCases.filter((c) => matchVCase(c, f));
    const total = list.length;
    const pages = Math.max(1, Math.ceil(total / PAGE_VCASES));
    if (state.vPage > pages) state.vPage = pages;
    if (state.vPage < 1) state.vPage = 1;
    const start = (state.vPage - 1) * PAGE_VCASES;
    const slice = list.slice(start, start + PAGE_VCASES);
    if (state.vOpenCase != null && !slice.some((c) => c.i === state.vOpenCase)) state.vOpenCase = null;

    const parts = [];
    if (f.company) parts.push(f.company);
    if (f.role) parts.push(vRoleLabel(f.role));
    if (f.level !== '') parts.push(Number(f.level) === 0 ? '其他处理' : LEVEL_LABELS[Number(f.level)]);
    $('#v-cases-count').innerHTML = `共 <b>${fmtInt(total)}</b> 件处理文书` + (parts.length ? ` · ${esc(parts.join(' / '))}` : '');

    const wrap = $('#v-cases-list');
    if (!total) {
      wrap.innerHTML = `<div class="table-card"><div class="empty-box">没有符合条件的处理文书。<br>可尝试调整筛选条件，或点击「重置筛选」。</div></div>`;
    } else {
      wrap.innerHTML = `<div class="table-card"><div class="table-scroll"><table class="data-table cases-table">
        <thead><tr>
          <th>文号 / 发文日期</th><th>公司</th><th>发文名称 / 问题概要</th><th>被处理人 · 处理结果</th><th>罚款 / 退赔</th><th></th>
        </tr></thead>
        <tbody>${slice.map((c) => renderVCaseRow(c)).join('')}</tbody>
      </table></div></div>`;
    }
    renderPager($('#v-cases-pager'), state.vPage, pages, total, (p) => {
      state.vPage = p;
      renderVCases();
      const card = $('#v-tab-cases .filter-card');
      window.scrollTo({ top: Math.max(0, (card ? card.offsetTop : 0) - 70), behavior: 'smooth' });
    });
  }

  function vChipMatched(x, f) {
    if (f.role) {
      if (f.role === 'management') { if (x.roleCategory !== 'management' && !x.isRegionalManager) return false; }
      else if (f.role === 'regional_manager') { if (!x.isRegionalManager) return false; }
      else if (x.roleCategory !== f.role) return false;
    }
    if (f.level !== '' && f.level != null && Number(x.level) !== Number(f.level)) return false;
    return !!(f.role || (f.level !== '' && f.level != null));
  }

  function vCaseMetaLine(c) {
    const bits = [];
    if (c.bu) bits.push(c.bu);
    if (c.region) bits.push(c.region);
    if (c.area) bits.push(c.area);
    if (c.violationKind) bits.push(c.violationKind);
    return bits.join(' · ');
  }

  function renderVCaseRow(c) {
    const f = state.vFilters;
    const isOpen = state.vOpenCase === c.i;
    const chips = (c.persons || []).map((x) => {
      const matched = vChipMatched(x, f);
      const roleTxt = vEntryRole(x, '·');
      return `<button type="button" class="chip ${matched ? 'is-target' : ''}" data-vname="${esc(x.name)}" title="${esc(x.result || '')}"><span class="chip-role">${esc(roleTxt)}</span>${esc(vName(x))} ${vBadge(x.level, x.levelLabel)}</button>`;
    }).join('');
    const storeChips = (c.stores || []).map((n) => `<span class="chip" title="线下门店（原表记载，未被列为被处理人）"><span class="chip-role">线下门店</span>${esc(n)}</span>`).join('');
    const metaLine = vCaseMetaLine(c);
    return `<tr class="row-main ${isOpen ? 'is-open' : ''}" data-vi="${c.i}">
      <td class="doc-cell">
        <div class="no">${c.h ? '历史台账 · 无文号' : esc(c.documentNumber || '未记载文号')}</div>
        <div class="dt">${esc(c.documentDate || '日期未登记')}</div>
      </td>
      <td class="c-hide-m"><div class="cell-main" style="font-weight:400;white-space:nowrap">${esc(c.company || '未分销售公司')}</div><div class="cell-sub">序号 ${esc(c.sequence || '—')}</div></td>
      <td class="c-td">
        <div class="v-title">${esc(c.documentName || '处理决定')}</div>
        ${metaLine ? `<div class="cell-sub" style="margin-top:2px">${esc(metaLine)}</div>` : ''}
        <div class="cell-sub" style="margin-top:4px">${esc(truncate(c.issue, 72))}</div>
      </td>
      <td class="c-td"><div class="chips">${chips}${storeChips || ((!chips) ? '<span class="v-empty-inline">未识别到被处理人</span>' : '')}</div></td>
      <td class="c-td">${vMoneyHtml(c.fineTotal, c.compensationTotal)}</td>
      <td class="c-arrow"><span class="icon-btn expand-btn" aria-hidden="true"><svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M6 9l6 6 6-6"/></svg></span></td>
    </tr>${isOpen ? renderVCaseDetailRow(c) : ''}`;
  }

  function renderVCaseDetailRow(c) {
    const warnings = (c.dataWarnings || []).slice();
    if (c.remark && c.remark !== '/' && c.dataWarnings && c.dataWarnings.length) {
      // 备注单独展示
    }
    const personsHtml = (c.persons || []).map((x) => {
      const p = state.vPersonByName.get(x.name);
      const roleTxt = vEntryRole(x, ' · ');
      const amtBits = [];
      if (Number(x.fine) > 0) amtBits.push(`<span>罚款 ${fmtQty(x.fine)} 元</span>`);
      if (Number(x.compensation) > 0) amtBits.push(`<span>退赔 ${fmtQty(x.compensation)} 元</span>`);
      return `<div class="v-person">
        <div class="v-person-head">
          <button type="button" class="v-person-link" data-vname="${esc(x.name)}" title="查看累计档案"><span class="v-person-name">${esc(vName(x))}</span><span class="v-person-role">${esc(roleTxt)}</span>${vBadge(x.level, x.levelLabel)}</button>
          ${x.nameInferred ? '<span class="chip badge-soft" title="原表姓名栏为空或为“/”，依据处理结果补全">姓名补全</span>' : ''}
          <span class="v-person-amt">${amtBits.join('')}</span>
        </div>
        <div class="v-person-result">${esc(x.result || (c.h ? '原表未记载处理结果' : '未记载处理结果'))}</div>
        ${p ? '' : '<div class="v-rec-warn">未匹配到人员档案</div>'}
      </div>`;
    }).join('');
    const gridItems = [
      ['销售公司', c.company || '—'], ['原表序号', c.sequence || '—'],
      ['文书名称', c.documentName || '—'],
      ['文号', c.documentNumber || (c.h ? '—（原表未记载文号）' : '—')],
      ['发文日期', c.documentDate || '—'], ['涉及人数', `${fmtInt((c.persons || []).length)} 人`],
      ...(c.bu ? [['事业部', c.bu]] : []),
      ...(c.region ? [['销售大区', c.region]] : []),
      ...(c.area ? [['销售区域', c.area]] : []),
      ...(c.violationKind ? [['违规类型', c.violationKind]] : []),
      ['罚款合计', (c.h && !Number(c.fineTotal)) ? '—（原表未记载）' : `${fmtQty(c.fineTotal || 0)} 元`],
      ['退赔合计', (c.h && !Number(c.compensationTotal)) ? '—（原表未记载）' : `${fmtQty(c.compensationTotal || 0)} 元`],
    ];
    const grid = gridItems.map(([k, v]) => `<div class="detail-item"><span>${esc(k)}</span><div>${esc(v)}</div></div>`).join('');
    return `<tr class="detail-row"><td colspan="6"><div class="detail-box">
      <div class="detail-grid">${grid}</div>
      <div class="detail-section"><h4>违规违纪问题（原文${c.h ? ' · 原表记载' : ''}）</h4><div class="decision-text">${esc(c.issue || '—')}</div></div>
      <div class="detail-section"><h4>处理决定（原文）</h4><div class="decision-text">${esc(c.decision || (c.h ? '—（原表未记载处理决定）' : '—'))}</div></div>
      ${(c.stores && c.stores.length) ? `<div class="detail-section"><h4>线下门店（原表记载，未列为被处理人）</h4><div class="chips">${c.stores.map((n) => `<span class="chip">${esc(n)}</span>`).join('')}</div></div>` : ''}
      <div class="detail-section"><h4>涉及人员及处理结果 <span style="font-weight:400;color:var(--muted)">（点击姓名查看累计档案与处分推算）</span></h4><div class="v-persons">${personsHtml || '<span class="v-empty-inline">原表未登记被处理人</span>'}</div></div>
      ${c.remark && c.remark !== '/' ? `<div class="detail-section"><h4>备注</h4><div class="decision-text">${esc(c.remark)}</div></div>` : ''}
      ${warnings.length ? `<div class="detail-section"><h4>数据校验提示</h4><ul class="warn-list">${warnings.map((w) => `<li>${esc(w)}</li>`).join('')}</ul></div>` : ''}
    </div></td></tr>`;
  }

  /* ---------- 人员累计 ---------- */
  function vPersonSearchHay(p) {
    return p._hay || norm([vName(p), ...(p.roleLabels || []), ...(p.roleDetails || [])].join(' ')).toLowerCase();
  }

  function vPeopleFiltered(pf, includeRole) {
    const q = norm(pf.q);
    return state.vPeople.filter((p) => {
      if (includeRole && pf.role && !vPersonMatchesRole(p, pf.role)) return false;
      if (pf.level !== '' && pf.level != null && !p._levelSet.has(Number(pf.level))) return false;
      if (q && vPersonSearchHay(p).indexOf(q) === -1) return false;
      return true;
    });
  }

  function renderVPeople() {
    if (!state.vYearData) return;
    const pf = state.vPeopleFilters;
    syncVPeopleControls();

    const base = vPeopleFiltered({ q: pf.q, level: pf.level }, false);
    const counts = { '': base.length };
    V_ROLE_ORDER.forEach((r) => { counts[r] = base.filter((p) => vPersonMatchesRole(p, r)).length; });
    renderSeg($('#v-p-role'), [
      { val: '', label: '全部', count: counts[''] },
      ...V_ROLE_ORDER.map((r) => ({ val: r, label: vRoleFilterLabel(r), count: counts[r] })),
    ], pf.role);

    let list = vPeopleFiltered(pf, true).slice();
    const sort = pf.sort;
    list.sort((a, b) => {
      if (sort === 'count') return b.caseCount - a.caseCount || b._disCount - a._disCount || a.name.localeCompare(b.name, 'zh-CN');
      if (sort === 'level') return b.highestLevel - a.highestLevel || b._disCount - a._disCount || a.name.localeCompare(b.name, 'zh-CN');
      if (sort === 'fine') return (b.fine || 0) - (a.fine || 0) || a.name.localeCompare(b.name, 'zh-CN');
      if (sort === 'recent') return (b.lastDate || '').localeCompare(a.lastDate || '') || b.caseCount - a.caseCount;
      return a.name.localeCompare(b.name, 'zh-CN');
    });

    const total = list.length;
    const pages = Math.max(1, Math.ceil(total / PAGE_VPEOPLE));
    if (state.vPeoplePage > pages) state.vPeoplePage = pages;
    if (state.vPeoplePage < 1) state.vPeoplePage = 1;
    const start = (state.vPeoplePage - 1) * PAGE_VPEOPLE;
    const slice = list.slice(start, start + PAGE_VPEOPLE);

    const parts = [];
    if (pf.role) parts.push(vRoleFilterLabel(pf.role));
    if (pf.level !== '') parts.push(Number(pf.level) === 0 ? '其他处理' : LEVEL_LABELS[Number(pf.level)]);
    const dealerN = state.vPeople.filter((p) => p._isDealer).length;
    const scopeNote = !pf.role && !parts.length && dealerN ? `（员工 ${fmtInt(state.vPeople.length - dealerN)} · 经销商 ${fmtInt(dealerN)}）` : '';
    $('#v-people-count').innerHTML = `共 <b>${fmtInt(total)}</b> 人${scopeNote}` + (parts.length ? ` · ${esc(parts.join(' / '))}` : '');

    const wrap = $('#v-people-list');
    if (!total) {
      wrap.innerHTML = `<div class="table-card"><div class="empty-box">没有符合条件的人员。</div></div>`;
    } else {
      wrap.innerHTML = `<div class="table-card"><div class="table-scroll"><table class="data-table people-table">
        <thead><tr><th>人员</th><th>角色</th><th>处理记录</th><th>最高处分</th><th>罚款 / 退赔</th><th>最近记录</th><th></th></tr></thead>
        <tbody>${slice.map((p) => renderVPersonRow(p)).join('')}</tbody>
      </table></div></div>`;
    }
    renderPager($('#v-people-pager'), state.vPeoplePage, pages, total, (p) => {
      state.vPeoplePage = p;
      renderVPeople();
      const vt = $('#v-tabs');
      window.scrollTo({ top: Math.max(0, (vt ? vt.offsetTop : 0) - 8), behavior: 'smooth' });
    });
  }

  function renderVPersonRow(p) {
    return `<tr class="row-main" data-vid="${esc(p.id)}">
      <td class="doc-cell">
        <div class="cell-main">${esc(vName(p))}</div>
        <div class="cell-sub">${esc(vPersonRole(p))}</div>
      </td>
      <td class="c-hide-m c-td"><span class="badge badge-soft">${esc((p.roleLabels || []).join('、') || '—')}</span></td>
      <td class="c-td cell-num"><b>${fmtInt(p.caseCount)}</b> 条${p._disCount ? `<div class="cell-sub">纪律处分 ${fmtInt(p._disCount)} 次</div>` : ''}</td>
      <td class="c-td">${p.highestLevel >= 1 ? vBadge(p.highestLevel, LEVEL_LABELS[p.highestLevel]) : '<span class="cell-sub">其他处理</span>'}</td>
      <td class="c-td">${vMoneyHtml(p.fine, p.compensation)}</td>
      <td class="c-hide-m c-td cell-num" style="color:var(--muted)">${esc(p.lastDate || '—')}</td>
      <td class="c-arrow"><span class="icon-btn" aria-hidden="true"><svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M9 6l6 6-6 6"/></svg></span></td>
    </tr>`;
  }

  /* ---------- 违规违纪抽屉 ---------- */
  function openViolationDrawerByName(name) {
    const p = state.vPersonByName ? state.vPersonByName.get(name) : null;
    if (!p) { toast('未找到该人员档案'); return; }
    openViolationDrawer(p.id);
  }
  function openViolationDrawer(id) {
    const p = state.vPersonById ? state.vPersonById.get(id) : null;
    if (!p) { toast('未找到该人员档案'); return; }
    state.vDrawerPerson = p;
    renderViolationDrawer(p);
    $('#drawer-mask').hidden = false;
    $('#drawer').classList.add('is-open');
    $('#drawer').setAttribute('aria-hidden', 'false');
    document.body.style.overflow = 'hidden';
    $('#drawer-body').scrollTop = 0;
  }

  function violationTimelineItem(p, ev) {
    const c = ev.case;
    const roleBit = ev.entry ? vEntryRole(ev.entry, ' · ') : '';
    const amt = ev.entry ? [
      Number(ev.entry.fine) > 0 ? `罚款 ${fmtQty(ev.entry.fine)} 元` : '',
      Number(ev.entry.compensation) > 0 ? `退赔 ${fmtQty(ev.entry.compensation)} 元` : '',
    ].filter(Boolean).join(' · ') : '';
    return `<li class="tl-item">
      <div class="tl-top"><span>${esc(ev.date || '日期未登记')}</span>${vBadge(ev.level, ev.label)}<span class="chip">${esc(c.company || '')}</span><span>${esc(c.documentNumber || '')}</span></div>
      <div class="tl-title">${esc(c.documentName || '处理决定')}</div>
      <div class="tl-meta">${roleBit ? `<b>${esc(roleBit)}：</b>` : ''}${esc(ev.result || (c.h ? '原表未记载处理结果' : '—'))}</div>
      ${amt ? `<div class="tl-meta" style="color:var(--muted)">${esc(amt)}</div>` : ''}
      <button type="button" class="tl-link" data-vjump="${ev.i}" data-vname="${esc(p.name)}">查看案件详情 →</button>
    </li>`;
  }

  function renderViolationDrawer(p) {
    $('#d-role').textContent = `${vPersonRole(p)} · 累计档案`;
    $('#d-name').textContent = vName(p);
    const parts = [];
    parts.push(`<div class="d-stat-row d-stat-row-4">
      <div class="d-stat"><b>${fmtInt(p.caseCount)}</b><span>处理记录</span></div>
      <div class="d-stat"><b>${fmtInt(p._disCount)}</b><span>纪律处分次数</span></div>
      <div class="d-stat"><b>${fmtQty(p.fine || 0)}</b><span>罚款（元）</span></div>
      <div class="d-stat"><b>${fmtQty(p.compensation || 0)}</b><span>退赔（元）</span></div>
    </div>`);
    parts.push(`<div class="d-alias-box">
      <div><b>角色：</b>${esc(vPersonRole(p))}</div>
      <div><b>记录期间：</b>${esc(p.firstDate || '—')} 至 ${esc(p.lastDate || '—')}</div>
    </div>`);

    if (p._isDealer) {
      parts.push(`<div class="v-rec-warn" style="background:#fcfbf7;border:1px solid var(--line);border-radius:10px;padding:10px 12px;font-size:12.5px;color:var(--ink-2);line-height:1.75">该主体为<b>经销商</b>，按商号归集处理记录，<b>不适用</b>员工处分年度累计升级与保留期再犯推算；对应处理按经销合同及倒窜货、市场管理相关办法执行。</div>`);
    } else if (p._disCount > 0) {
      const defDate = todayStr() >= (p.lastDate || '') ? todayStr() : (p.lastDate || todayStr());
      parts.push(`<div class="d-sec-title">下一次处分推算</div>
        <div class="rec-card">
          <div class="rec-controls">
            <select id="v-rec-level" aria-label="本次拟定处分">${[1, 2, 3, 4].map((l) => `<option value="${l}">${esc(LEVEL_LABELS[l])}</option>`).join('')}</select>
            <input id="v-rec-date" type="date" value="${esc(defDate)}" aria-label="拟处理日期" style="height:34px;border:1px solid #d9d4c7;border-radius:8px;padding:0 8px;background:#fff;color:var(--ink)">
          </div>
          <div id="v-rec-out"></div>
        </div>`);
    } else {
      parts.push(`<div class="v-rec-warn" style="background:#fcfbf7;border:1px solid var(--line);border-radius:10px;padding:10px 12px;font-size:12.5px;color:var(--ink-2);line-height:1.75">本年度无通报批评及以上的纪律处分记录，不适用处分累计升级与保留期再犯推算。</div>`);
    }

    parts.push(`<div class="d-sec-title">处理记录明细（${fmtInt(p.caseCount)} 条，按时间倒序）</div>`);
    parts.push(`<ul class="timeline">${p._events.map((ev) => violationTimelineItem(p, ev)).join('')}</ul>`);
    $('#drawer-body').innerHTML = parts.join('');
    updateVDrawerRec();
  }

  function updateVDrawerRec() {
    const p = state.vDrawerPerson;
    if (!p) return;
    const out = $('#v-rec-out');
    if (!out) return;
    const level = Number($('#v-rec-level').value) || 1;
    const date = $('#v-rec-date').value;
    if (!date) { out.innerHTML = '<div class="v-rec-warn">请选择拟处理日期。</div>'; return; }
    out.innerHTML = buildRecommendationHtml(p, level, date);
  }

  /* ---------- 处分推算页 ---------- */
  function renderVCalcInit() {
    const sel = $('#v-c-person');
    if (!sel) return;
    const cur = sel.value;
    const emps = state.vPeople.filter((p) => !p._isDealer).slice().sort((a, b) => {
      if (b._disCount !== a._disCount) return b._disCount - a._disCount;
      return a.name.localeCompare(b.name, 'zh-CN');
    });
    sel.innerHTML = `<option value="">— 选择员工 —</option>` + emps.map((p) => {
      const bits = [vName(p), vPersonRole(p)];
      bits.push(p._disCount ? `处分 ${p._disCount} 次` : '无纪律处分');
      return `<option value="${esc(p.id)}">${esc(bits.join(' · '))}</option>`;
    }).join('');
    if (cur && state.vPersonById.has(cur)) sel.value = cur;
    const dateEl = $('#v-c-date');
    if (dateEl && !dateEl.value) dateEl.value = todayStr();
    const slot = $('#v-c-result');
    if (slot && !slot.dataset.done) {
      slot.innerHTML = `<div class="cr-tip">选择员工、本次拟定处分和拟处理日期后点击「开始推算」，系统按第十四条年度累计升级与第十五条保留期内再犯两条规则取较严结果，给出建议最终处分。该员工历史处分记录会自动带入，无需手工录入。</div>`;
    }
    if (slot && slot.dataset.done) runVCalcTab();
  }

  function runVCalcTab() {
    const id = $('#v-c-person').value;
    const level = Number($('#v-c-level').value) || 1;
    const date = $('#v-c-date').value;
    const slot = $('#v-c-result');
    if (!slot) return;
    if (!id) { toast('请先选择员工'); return; }
    const p = state.vPersonById.get(id);
    if (!p) { toast('未找到该员工档案'); return; }
    if (!date) { toast('请选择拟处理日期'); return; }
    slot.innerHTML = buildRecommendationHtml(p, level, date) +
      `<div class="cr-tip">推算对象：${esc(vName(p))}（${esc(vPersonRole(p))}），本年度已计入纪律处分 ${fmtInt(p._disCount)} 次。如需修改处分等级或日期，调整后点击「开始推算」即可。</div>`;
    slot.dataset.done = '1';
  }

  /* ---------- 制度依据 ---------- */
  function renderVPolicy() {
    if (!state.vMeta) return;
    const policy = state.vMeta.policy || {};
    const levels = policy.levels || [];
    const stats = (state.vYearData && state.vYearData.stats) || {};
    const focusText = {
      1: '年度内累计 3 次升为书面警告。',
      2: '年度内累计 3 次升为降职（级）、降薪。',
      3: '年度内再受书面警告及以上处分应辞退；保留期 3–12 个月。',
      4: '解除劳动合同。',
    };
    const rows = levels.map((l) => {
      const keep = l.retentionMonths != null
        ? `${l.retentionMonths} 个月`
        : (l.retentionMonthsMin != null ? `${l.retentionMonthsMin}–${l.retentionMonthsMax} 个月（决定书写明执行期的以写明期限为准，未写明按 ${l.retentionMonthsMin} 个月下限推算）` : '—');
      return `<tr><td>${vBadge(l.level, l.label)}</td><td style="white-space:normal">${esc(keep)}</td><td style="white-space:normal">${esc(focusText[l.level] || '—')}</td></tr>`;
    }).join('');
    const refs = (policy.references || []).map((r) => `<li>${esc(r)}</li>`).join('');
    const html = [];
    html.push(`<div class="policy-hero">
      <h2>《${esc(policy.name || '员工违规违纪管理办法（试行）')}》</h2>
      <div class="doc-no">文号：${esc(policy.documentNumber || '—')} · 施行日期：${esc(policy.effectiveDate || '—')}</div>
      <p>本页违规违纪台账、人员累计与处分推算依据上述管理办法整理，覆盖通报批评、书面警告、降职（级）/降薪、辞退四级纪律处分。推算结果仅作为制度辅助，最终处理以正式审批文件为准。</p>
    </div>`);
    html.push(`<div class="policy-note-grid">
      <div class="policy-note"><h3>处分种类（第四条）</h3><p>纪律处分分为 <b>通报批评、书面警告、降职（级）/降薪、辞退</b> 四类。<b>免职（组织处理）、经济处理（罚款、退赔）、警示、取消签约、经销商处理</b>等不属于纪律处分，<b>不计入</b>年度累计，在台账中列为“其他处理”。</p></div>
      <div class="policy-note"><h3>处分保留期（第五条）</h3><p>通报批评 <b>1 个月</b>、书面警告 <b>3 个月</b>、降职（级）/降薪 <b>3–12 个月</b>。保留期内再次违规的，按第十五条升级或延长保留期；超出保留期的，不适用保留期再犯升级，但仍计入同一年度累计次数。</p></div>
      <div class="policy-note"><h3>台账归并口径</h3><p>年度累计处分次数、保留期再犯与年度统计均按 <b>自然年度</b> 独立核算，不跨年累计。同一人按姓名归并处理记录；<b>经销商按商号单列</b>，不适用员工处分累计升级与保留期再犯推算。</p></div>
    </div>`);
    html.push(`<div class="scenario-card">
      <div class="scenario-head"><h3>处分种类与保留期</h3><span class="role-tags"><span class="badge badge-soft">第四条</span><span class="badge badge-soft">第五条</span></span></div>
      <div class="scenario-body"><table class="v-policy-table"><thead><tr><th>处分种类</th><th>保留期</th><th>累计与再犯要点</th></tr></thead><tbody>${rows}</tbody></table></div>
    </div>`);
    html.push(`<div class="scenario-card">
      <div class="scenario-head"><h3>年度内累计升级（第十四条）</h3><span class="role-tags"><span class="badge badge-soft">同一年度内累计</span></span></div>
      <div class="scenario-body"><table class="srule-table"><thead><tr><th>年度内已受处分</th><th>本次拟定处分</th><th>处理结果</th></tr></thead><tbody>
        <tr><td>通报批评 2 次</td><td>通报批评</td><td class="s-res">书面警告</td></tr>
        <tr><td>书面警告 2 次</td><td>书面警告</td><td class="s-res">降职（级）、降薪</td></tr>
        <tr><td>已受降职（级）/降薪</td><td>书面警告及以上</td><td class="s-res">辞退</td></tr>
      </tbody></table></div>
    </div>`);
    html.push(`<div class="scenario-card">
      <div class="scenario-head"><h3>处分保留期内再犯（第十五条）</h3><span class="role-tags"><span class="badge badge-soft">原处分在保留期内</span></span></div>
      <div class="scenario-body"><table class="srule-table"><thead><tr><th>原处分（保留期）</th><th>本次构成通报批评</th><th>本次构成书面警告及以上</th></tr></thead><tbody>
        <tr><td>通报批评（1 个月）</td><td class="s-res">书面警告</td><td class="s-res">书面警告 → 降职（级）、降薪</td></tr>
        <tr><td>书面警告（3 个月）</td><td class="s-res">书面警告，保留期延长 1 个月</td><td class="s-res">降职（级）、降薪</td></tr>
        <tr><td>降职（级）/降薪（3–12 个月）</td><td class="s-res">维持降职/降薪，保留期延长 1 个月</td><td class="s-res">辞退</td></tr>
      </tbody></table></div>
    </div>`);
    html.push(`<div class="scenario-card">
      <div class="scenario-head"><h3>从轻、从重与人工复核（第十六条、第十七条）</h3></div>
      <div class="scenario-body">
        <ul class="scenario-notes">
          <li>存在主动交代、配合调查、挽回损失等情形的，可以从轻或减轻处理；存在胁迫他人违规、伪造证据、团伙违规等情形的，应当从重处理。</li>
          <li>系统推算仅按“年度累计次数 + 保留期内再犯”两条规则自动计算，不包含上述从轻、从重情节，出现相关情形时须人工复核后确定最终处分。</li>
          <li>降职（级）/降薪的保留期如决定书载明“执行期 N 个月”，按载明期限计算；未载明的按 3 个月下限推算，实际执行中由人力资源部门认定。</li>
        </ul>
      </div>
    </div>`);
    if (refs) {
      html.push(`<div class="policy-hero" style="margin-top:16px">
        <h2 style="font-size:17px">制度条文摘录</h2>
        <ul class="scenario-notes" style="margin-top:8px">${refs}</ul>
      </div>`);
    }
    if (stats.warnings) {
      html.push(`<div class="v-rec-warn" style="margin-top:12px">数据说明：本年度台账有 ${fmtInt(stats.warnings)} 件文书存在数据校验提示（如人员姓名原表为空或为“/”，已依据处理结果补全），已在对应案件详情中标注，请结合原始文件核对。</div>`);
    }
    $('#v-policy-content').innerHTML = html.join('');
  }

  /* ---------------- 事件绑定 ---------------- */
  function bindEvents() {
    // 登录
    $('#login-form').addEventListener('submit', (e) => {
      e.preventDefault();
      const accEl = $('#login-account');
      const pwEl = $('#login-password');
      const acc = accEl ? accEl.value.trim() : '';
      const pw = pwEl ? pwEl.value.trim() : '';
      if (!acc) { $('#login-error').textContent = '请输入账号'; if (accEl) accEl.focus(); return; }
      if (!pw) { $('#login-error').textContent = '请输入密码'; if (pwEl) pwEl.focus(); return; }
      tryUnlock(acc, pw, false);
    });
    $('#lock-btn').addEventListener('click', lockApp);
    $('#switch-ledger-btn').addEventListener('click', enterChooser);

    // 台账选择页
    $('#chooser-view').addEventListener('click', (e) => {
      const lock = e.target.closest('#chooser-lock');
      if (lock) { lockApp(); return; }
      const card = e.target.closest('.ledger-card[data-ledger]');
      if (card) enterLedger(card.dataset.ledger);
    });

    // 年度
    $('#year-switch').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-year]');
      if (!btn || !state.ledger) return;
      const y = btn.dataset.year;
      if (String(y) === String(activeYear())) return;
      closeDrawer();
      if (state.ledger === 'violation') {
        prepareViolationYear(y);
        resetVFilters();
        state.vPeopleFilters = { role: '', level: '', q: '', sort: 'count' };
        state.vPeoplePage = 1;
        state.vTab = 'cases';
        renderViolationAll();
        return;
      }
      if (!state.payload) return;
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
    $('#v-tabs').addEventListener('click', (e) => {
      const btn = e.target.closest('.tab');
      if (btn) switchVTab(btn.dataset.vtab);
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
    if ($('#c-company')) $('#c-company').addEventListener('change', () => {
      if ($('#c-person').value === '__manual__') fillCalcUnitOptions();
      updateCalcPersonState();
      if ($('#c-result').dataset.done) runRecognition();
    });
    if ($('#c-unit')) $('#c-unit').addEventListener('change', () => {
      updateCalcPersonState();
      if ($('#c-result').dataset.done) runRecognition();
    });
    if ($('#c-region')) $('#c-region').addEventListener('change', () => {
      if ($('#c-result').dataset.done) runRecognition();
    });
    $('#c-run').addEventListener('click', runRecognition);
    $('#r-scenario').addEventListener('change', () => { toggleRate(); runScenarioCalc(); });
    $('#r-run').addEventListener('click', runScenarioCalc);
    $('#r-count').addEventListener('keydown', (e) => { if (e.key === 'Enter') runScenarioCalc(); });
    $$('input[name="r-rate"]').forEach((el) => el.addEventListener('change', runScenarioCalc));

    // 标签页与年度重置时需保持控件一致
    $('#c-person').addEventListener('focus', () => { /* placeholder */ });

    /* ---------- 违规违纪台账事件 ---------- */
    const onVCaseFilterChange = () => {
      const f = state.vFilters;
      f.company = $('#v-f-company').value;
      f.role = $('#v-f-role').value;
      f.level = $('#v-f-level').value;
      state.vPage = 1; state.vOpenCase = null;
      renderVCases();
    };
    $('#v-f-company').addEventListener('change', onVCaseFilterChange);
    $('#v-f-role').addEventListener('change', onVCaseFilterChange);
    $('#v-f-level').addEventListener('change', onVCaseFilterChange);
    let vqTimer = null;
    $('#v-f-q').addEventListener('input', () => {
      clearTimeout(vqTimer);
      vqTimer = setTimeout(() => {
        state.vFilters.q = $('#v-f-q').value;
        state.vPage = 1; state.vOpenCase = null;
        renderVCases();
      }, 160);
    });
    $('#v-f-reset').addEventListener('click', () => {
      resetVFilters();
      syncVCaseControls();
      renderVCases();
    });

    const onVCaseListClick = (e) => {
      const link = e.target.closest('.v-person-link, .chip[data-vname]');
      if (link) {
        e.stopPropagation();
        openViolationDrawerByName(link.dataset.vname);
        return;
      }
      const row = e.target.closest('tr.row-main');
      if (!row || row.dataset.vi == null) return;
      const i = Number(row.dataset.vi);
      state.vOpenCase = state.vOpenCase === i ? null : i;
      renderVCases();
    };
    $('#v-cases-list').addEventListener('click', onVCaseListClick);

    // 人员累计
    $('#v-p-role').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-val]');
      if (!btn) return;
      state.vPeopleFilters.role = btn.dataset.val;
      state.vPeoplePage = 1;
      renderVPeople();
    });
    $('#v-p-level').addEventListener('change', () => {
      state.vPeopleFilters.level = $('#v-p-level').value;
      state.vPeoplePage = 1;
      renderVPeople();
    });
    let vpqTimer = null;
    $('#v-p-q').addEventListener('input', () => {
      clearTimeout(vpqTimer);
      vpqTimer = setTimeout(() => {
        state.vPeopleFilters.q = $('#v-p-q').value;
        state.vPeoplePage = 1;
        renderVPeople();
      }, 160);
    });
    $('#v-p-sort').addEventListener('change', () => {
      state.vPeopleFilters.sort = $('#v-p-sort').value;
      state.vPeoplePage = 1;
      renderVPeople();
    });
    $('#v-people-list').addEventListener('click', (e) => {
      const row = e.target.closest('tr[data-vid]');
      if (row) openViolationDrawer(row.dataset.vid);
    });

    // 抽屉内：处分推算控件
    const onVDrawerRecChange = (e) => {
      if (e.target && (e.target.id === 'v-rec-level' || e.target.id === 'v-rec-date')) updateVDrawerRec();
    };
    $('#drawer-body').addEventListener('change', onVDrawerRecChange);
    $('#drawer-body').addEventListener('input', onVDrawerRecChange);
    $('#drawer-body').addEventListener('click', (e) => {
      const vjump = e.target.closest('[data-vjump]');
      if (!vjump) return;
      const i = Number(vjump.dataset.vjump);
      const name = vjump.dataset.vname || '';
      closeDrawer();
      if (state.ledger !== 'violation') return;
      state.vTab = 'cases';
      resetVFilters();
      state.vFilters.q = name;
      state.vOpenCase = i;
      syncVCaseControls();
      const list = state.vCases.filter((c) => matchVCase(c, state.vFilters));
      const idx = list.findIndex((c) => c.i === i);
      state.vPage = idx >= 0 ? Math.floor(idx / PAGE_VCASES) + 1 : 1;
      renderVTabs();
      renderViolationTabVisibility();
      renderVCases();
      window.scrollTo({ top: 0, behavior: 'smooth' });
    });

    // 处分推算页
    $('#v-c-run').addEventListener('click', runVCalcTab);
    $('#v-c-person').addEventListener('change', () => {
      const slot = $('#v-c-result');
      if (slot && slot.dataset.done) runVCalcTab();
    });
    $('#v-c-level').addEventListener('change', () => {
      const slot = $('#v-c-result');
      if (slot && slot.dataset.done) runVCalcTab();
    });
    $('#v-c-date').addEventListener('change', () => {
      const slot = $('#v-c-result');
      if (slot && slot.dataset.done) runVCalcTab();
    });
  }

  /* ---------------- 启动 ---------------- */
  const APP_BUILD = '20261227j';
  /* 线上 HTML 更新后自动带版本参数重载，避免微信/浏览器缓存旧页面 */
  async function ensureFreshBuild() {
    try {
      if (sessionStorage.getItem('dc_fresh_try')) return; // 每次会话只自动重载一次，避免死循环
      const res = await fetch('index.html?t=' + Date.now(), { cache: 'no-store' });
      if (!res.ok) return;
      const html = await res.text();
      const m = html.match(/name="build" content="([^"]+)"/);
      if (m && m[1] && m[1] !== APP_BUILD) {
        sessionStorage.setItem('dc_fresh_try', m[1]);
        const u = new URL(location.href);
        u.searchParams.set('v', m[1]);
        location.replace(u.toString());
      }
    } catch (e) { /* 网络异常时忽略 */ }
  }

  function boot() {
    ensureFreshBuild();
    renderYearLabels();
    bindEvents();
    renderYearSwitch();
    let savedAcc = '', savedPw = '';
    try { savedAcc = sessionStorage.getItem('dc_acc') || ''; savedPw = sessionStorage.getItem('dc_pw') || ''; } catch (e) { savedAcc = ''; savedPw = ''; }
    if (savedAcc && savedPw) tryUnlock(savedAcc, savedPw, true);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
