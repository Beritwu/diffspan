'use strict';
(function () {
  const state = {
    token: '', connected: false, workspaces: [], rootIndex: 0,
    directoryEnabled: true, hasStateDir: false, activeView: 'review',
    activeSessionId: '', pendingSessionId: '',
    wbPending: null, obPending: null, tmPending: null,
    qStagePending: null, qRestorePending: null, qPurgePending: null
  };
  const RETAINED_ENUM = { LastRetainedOriginal: true };
  const RECLAIMABLE_ENUM = { ByteVerifiedDuplicateReclaimable: true };

  function byId(id) { return document.getElementById(id); }
  function clearNode(node) { if (!node) return; while (node.firstChild) node.removeChild(node.firstChild); }
  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }
  function showEl(node, visible) { if (node) node.classList.toggle('is-hidden', !visible); }
  function val(id) { const n = byId(id); return n && n.value !== undefined && n.value !== null ? String(n.value) : ''; }
  function checked(id) { const n = byId(id); return !!(n && n.checked); }
  function setLines(id, arr) { const n = byId(id); if (n) n.value = (arr || []).join('\n'); }
  function parseLines(text) {
    return String(text || '').split(/\r?\n/).map(function (l) { return l.trim(); }).filter(function (l) { return l.length > 0; });
  }
  function showAlert(msg, kind) {
    const node = byId('global-alert');
    if (!node) return;
    const k = kind === 'ok' || kind === 'error' || kind === 'warn' ? kind : 'info';
    node.className = 'alert-bar alert-' + k;
    node.textContent = msg || '';
    node.classList.remove('is-hidden');
  }
  function hideAlert() {
    const node = byId('global-alert');
    if (!node) return;
    node.textContent = '';
    node.classList.add('is-hidden');
  }
  function makeEmpty(text) { return el('div', 'empty-state', text); }
  function renderKvGrid(container, pairs) {
    if (!container) return;
    const grid = el('div', 'metric-grid');
    (pairs || []).forEach(function (pair) {
      const card = el('div', 'metric-card');
      card.appendChild(el('div', 'metric-label', pair[0]));
      const v = pair[1];
      card.appendChild(el('div', 'metric-value', v === undefined || v === null || v === '' ? '-' : v));
      grid.appendChild(card);
    });
    container.appendChild(grid);
  }
  function makeTable(headers, rows) {
    const table = el('table', 'data-table');
    const thead = el('thead');
    const hr = el('tr');
    headers.forEach(function (h) { hr.appendChild(el('th', null, h)); });
    thead.appendChild(hr);
    table.appendChild(thead);
    const tbody = el('tbody');
    rows.forEach(function (cells) {
      const tr = el('tr');
      cells.forEach(function (c) { tr.appendChild(el('td', null, c === undefined || c === null ? '' : c)); });
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    return table;
  }
  function isKnownChangeKind(raw) {
    const s = String(raw || '').trim().toLowerCase();
    return s === 'modified' || s === 'removed' || s === 'added';
  }
  function primitiveText(v) {
    if (v === null || v === undefined) return '';
    if (typeof v === 'string') return v.trim() === '' ? '' : v;
    if (typeof v === 'number' || typeof v === 'boolean') return String(v);
    return '';
  }
  function pickWhitelistedText(obj, keys) {
    for (let i = 0; i < keys.length; i += 1) {
      const t = primitiveText(obj[keys[i]]);
      if (t !== '') return t;
    }
    if (isKnownChangeKind(obj.kind)) {
      const mapped = labelChangeKind(obj.kind);
      if (typeof mapped === 'string' && mapped !== '') return mapped;
    }
    const tails = ['rel_path', 'path', 'cell_ref'];
    for (let j = 0; j < tails.length; j += 1) {
      const t = primitiveText(obj[tails[j]]);
      if (t !== '') return t;
    }
    return '';
  }
  function planText(item) {
    if (item === null || item === undefined) return '';
    if (typeof item === 'string') return item;
    if (typeof item === 'number' || typeof item === 'boolean') return String(item);
    if (Array.isArray(item)) return item.map(planText).filter(Boolean).join(' / ');
    if (typeof item === 'object') {
      const picked = pickWhitelistedText(item, ['summary', 'description', 'label', 'note']);
      return picked !== '' ? picked : '审阅计划项';
    }
    return '';
  }
  function sceneText(item) {
    if (item === null || item === undefined) return '-';
    if (typeof item === 'string' || typeof item === 'number' || typeof item === 'boolean') return String(item);
    if (Array.isArray(item)) {
      const joined = item.map(sceneText).filter(function (x) { return x !== '' && x !== '-'; }).join(' / ');
      return joined !== '' ? joined : '-';
    }
    if (typeof item === 'object') {
      const picked = pickWhitelistedText(item, ['summary', 'description', 'label', 'note', 'title', 'text']);
      return picked !== '' ? picked : '审阅场景';
    }
    return '-';
  }
  function anchorText(anchor) {
    if (anchor === null || anchor === undefined || anchor === '') return '';
    if (typeof anchor === 'string') return anchor;
    if (typeof anchor === 'number' || typeof anchor === 'boolean') return String(anchor);
    if (Array.isArray(anchor)) return anchor.map(anchorText).filter(Boolean).join(' / ');
    if (typeof anchor === 'object') {
      const picked = pickWhitelistedText(anchor, ['ref', 'summary', 'description', 'label', 'note']);
      return picked !== '' ? picked : '定位锚点';
    }
    return '';
  }
  function valueText(v) {
    if (v === null || v === undefined) return '';
    if (typeof v === 'string') return v;
    if (typeof v === 'number' || typeof v === 'boolean') return String(v);
    return sceneText(v);
  }
  function parseIndex(raw) {
    const s = String(raw || '').trim();
    if (s === '') return null;
    if (!/^\d+$/.test(s)) throw new Error('行列号必须为非负整数');
    return Number(s);
  }
  function fmtBytes(n) {
    if (n === null || n === undefined || n === '') return '未知';
    const value = Number(n);
    if (!Number.isFinite(value)) return '未知';
    if (value === 0) return '0 B';
    const sign = value < 0 ? '-' : '';
    let size = Math.abs(value);
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let idx = 0;
    while (size >= 1024 && idx < units.length - 1) { size /= 1024; idx += 1; }
    const num = idx === 0 ? String(Math.round(size)) : size.toFixed(size >= 10 ? 1 : 2).replace(/\.?0+$/, '');
    return sign + num + ' ' + units[idx];
  }
  function shortFingerprint(rev) {
    const s = String(rev || '').trim();
    if (!s) return '-';
    const stripped = s.replace(/^[a-z0-9_-]+:/i, '');
    return stripped.slice(0, 12) || '-';
  }
  function fmtRange(minB, maxB) {
    const lo = fmtBytes(minB === undefined || minB === null ? 0 : minB);
    const hi = fmtBytes(maxB === undefined || maxB === null ? 0 : maxB);
    return lo === hi ? lo : (lo + ' ~ ' + hi);
  }
  function workspaceLabel(rootIdx) {
    const idx = Number(rootIdx);
    const i = Number.isFinite(idx) ? idx : 0;
    const ws = state.workspaces[i];
    if (typeof ws === 'string' && ws) return ws;
    if (ws && typeof ws === 'object') return ws.label || ws.name || ('工作区 ' + (i + 1));
    return '工作区 ' + (i + 1);
  }
  function sameSnapshot(a, b) {
    if (a === b) return true;
    if (a === null || b === null || a === undefined || b === undefined) return false;
    if (typeof a !== typeof b) return false;
    if (typeof a !== 'object') return false;
    if (Array.isArray(a) !== Array.isArray(b)) return false;
    if (Array.isArray(a)) {
      if (a.length !== b.length) return false;
      for (let i = 0; i < a.length; i += 1) { if (!sameSnapshot(a[i], b[i])) return false; }
      return true;
    }
    const ka = Object.keys(a);
    const kb = Object.keys(b);
    if (ka.length !== kb.length) return false;
    for (let i = 0; i < ka.length; i += 1) {
      const k = ka[i];
      if (!Object.prototype.hasOwnProperty.call(b, k)) return false;
      if (!sameSnapshot(a[k], b[k])) return false;
    }
    return true;
  }

  function labelSource(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (!s) return '本地索引';
    if (s.indexOf('deleted') >= 0) return '已删除条目记录';
    if (s.indexOf('old') >= 0 || s.indexOf('history') >= 0 || s.indexOf('change') >= 0) return '历史变更记录';
    if (s.indexOf('active') >= 0) return '全文索引命中';
    return '本地索引';
  }
  function labelDisposition(raw) {
    const s = String(raw || '').trim();
    if (s === 'LastRetainedOriginal') return '保留原件';
    if (s === 'ByteVerifiedDuplicateReclaimable') return '可安全清理副本';
    if (s === 'HardlinkAliasNoReclaim') return '硬链接别名（不占额外空间）';
    if (s === 'SuspectedFingerprintCollision') return '内容不一致（不可清理）';
    if (s === 'UnreadableOrDrifted') return '读取受限或已变更';
    return '待核验';
  }
  function isRetainedMember(rel, disp, retained) {
    if (rel === retained) return true;
    if (Object.prototype.hasOwnProperty.call(RETAINED_ENUM, disp)) return true;
    if (disp !== '' && !Object.prototype.hasOwnProperty.call(RECLAIMABLE_ENUM, disp)) return true;
    return false;
  }
  function labelMode(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (s === 'semantic') return '语义对比';
    if (s === 'exact') return '精确对比';
    if (s === 'quick') return '快速对比';
    return '标准对比';
  }
  function labelScope(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (s === 'full') return '整个快照';
    if (s === 'subtree') return '指定子树';
    if (s === 'selected') return '选定条目';
    return '指定范围';
  }
  function labelStatus(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (s === 'applied') return '已写回';
    if (s === 'no_change') return '未写入';
    if (s === 'restored') return '已恢复';
    if (s === 'partial_skipped') return '部分跳过';
    if (s === 'staged') return '已移入隔离区';
    if (s === 'purged') return '已永久清空';
    if (s === 'active' || s === 'open') return '进行中';
    if (s === 'closed') return '已结束';
    if (s === 'committed') return '已确认';
    if (s === 'draft') return '草稿';
    if (s === 'ok' || s === 'healthy') return '正常';
    return '状态未知';
  }
  function labelPhase(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (s === 'verified') return '已校验提交';
    if (s === 'committed') return '已提交';
    if (s === 'staged') return '已暂存';
    if (s === 'rolled_back' || s === 'rolledback') return '已回滚';
    if (s === 'aborted') return '已中止';
    if (s === 'prepared') return '已准备';
    return '已处理';
  }
  function labelDecision(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (s === 'keep') return '保留';
    if (s === 'replace') return '替换';
    if (s === 'reject') return '驳回';
    if (s === 'note') return '仅记录';
    if (s === 'accept') return '采用';
    return '未决';
  }
  function labelTool(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (s === 'select') return '选区';
    if (s === 'pin') return '定位标记';
    if (s === 'highlight') return '高亮';
    if (s === 'note') return '旁注';
    if (s === 'review') return '审阅';
    return '批注';
  }
  function labelTargetKind(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (s === 'project') return '项目工作区';
    if (s === 'file') return '单个文件';
    if (s === 'pair') return '双文件对比';
    if (s === 'directory') return '目录';
    return '审阅目标';
  }
  function labelSeverity(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (s === 'critical') return '严重';
    if (s === 'high') return '高风险';
    if (s === 'medium') return '中风险';
    if (s === 'low') return '低风险';
    return '待核验';
  }
  function labelLeakCategory(raw) {
    const s = String(raw || '').toLowerCase().replace(/[^a-z0-9]/g, '');
    if (s === 'privatekeypem') return '私钥凭证';
    if (s === 'apisecretortoken') return '接口密钥或令牌';
    if (s === 'chinesenationalid') return '身份证号';
    if (s === 'bankcardluhn') return '银行卡号';
    if (s === 'sensitivepii') return '敏感个人信息';
    if (s === 'phonenumber') return '电话号码';
    if (s === 'localmachinepath') return '本机绝对路径';
    if (s === 'docxuncleanedcomment') return '文档未清理批注';
    if (s === 'docxtrackedrevision') return '文档修订痕迹';
    if (s === 'xlsxhiddensheet') return '隐藏工作表';
    if (s === 'xlsxexternalworkbookref') return '外部工作簿引用';
    if (s === 'xlsxformulaoverwritten') return '公式被覆盖';
    if (s === 'uncoveredarchivebudget') return '超出扫描预算';
    if (s === 'xlsxuncleanedcomment') return '表格未清理批注';
    if (s === 'pptxspeakernotes') return '演讲者备注';
    if (s === 'pptxuncleanedcomment') return '演示文稿批注';
    if (s === 'unsupportedorunverifiedformat') return '不支持或未核验格式';
    return '外发风险项';
  }
  function labelChangeKind(kind, kindLabel) {
    if (typeof kindLabel === 'string' && kindLabel.trim() !== '') return kindLabel;
    const k = String(kind || '').trim().toLowerCase();
    if (k === 'modified') return '修改';
    if (k === 'removed') return '删除';
    if (k === 'added') return '新增';
    return '变更';
  }
  function labelTimelineKind(raw) {
    const s = String(raw || '').toLowerCase().replace(/[^a-z0-9]/g, '');
    if (s === 'manualanchor') return '手动备份锚点';
    if (s === 'activesnapshot') return '自动快照';
    return '历史快照';
  }
  function fmtTimestamp(ms) {
    const n = typeof ms === 'number' ? ms : Number(ms);
    if (Number.isFinite(n) && n > 0) return new Date(n).toLocaleString('zh-CN', { hour12: false });
    return '-';
  }
  function formatLineLoc(left, right) {
    const parts = [];
    if (left !== null && left !== undefined && left !== '') parts.push('左 ' + String(left) + ' 行');
    if (right !== null && right !== undefined && right !== '') parts.push('右 ' + String(right) + ' 行');
    return parts.length ? parts.join(' · ') : '-';
  }

  async function apiFetch(method, path, body, opts) {
    const options = opts || {};
    const headers = {};
    if (state.token) headers['X-DiffSpan-Token'] = state.token;
    const init = { method: method, credentials: 'same-origin', cache: 'no-store', headers: headers };
    if (body !== undefined) { headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(body); }
    let res;
    try { res = await fetch(path, init); }
    catch (err) {
      if (!options.allowError) {
        const e = new Error('网络请求失败');
        e.status = 0;
        e.code = '';
        throw e;
      }
      return { status: 0, ok: false, data: {} };
    }
    let data = null;
    let text = '';
    try { text = await res.text(); } catch (e) { text = ''; }
    if (text) { try { data = JSON.parse(text); } catch (e) { data = null; } }
    const parsedJson = (data !== null && typeof data === 'object' && !Array.isArray(data));
    if (!parsedJson) data = {};
    let ok = res.ok && data.ok !== false;
    let message = (data.error && data.error.message) || ('请求失败 (' + res.status + ')');
    if (method !== 'GET') {
      if (!text || !parsedJson) { ok = false; message = '回执无法解析，请核对磁盘状态'; }
    } else if (res.ok && !parsedJson) {
      ok = false;
      message = '响应格式异常，请稍后重试';
    }
    if (!options.allowError && !ok) {
      const err = new Error(message);
      err.status = res.status;
      err.code = (data.error && data.error.code) || '';
      throw err;
    }
    return { status: res.status, ok: ok, data: data };
  }

  function bindClick(id, fn) {
    const node = byId(id);
    if (!node) return;
    node.addEventListener('click', function () {
      if (node.disabled) return;
      const run = async function () {
        node.disabled = true;
        node.setAttribute('aria-busy', 'true');
        try { await fn(); }
        catch (err) { showAlert((err && err.message) || '操作失败', 'error'); }
        finally {
          node.removeAttribute('aria-busy');
          if (node.getAttribute('data-locked') !== '1') node.disabled = false;
        }
      };
      run();
    });
  }
  function makeRowInteractive(row, onActivate) {
    row.setAttribute('tabindex', '0');
    row.setAttribute('role', 'button');
    row.addEventListener('click', function () { onActivate(); });
    row.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        onActivate();
      }
    });
  }
  function bindInput(id, ev, fn) {
    const node = byId(id);
    if (node) node.addEventListener(ev, fn);
  }
  function runSafe(fn) {
    Promise.resolve().then(fn).catch(function (err) {
      showAlert((err && err.message) || '操作失败', 'error');
    });
  }

  function switchView(viewName) {
    state.activeView = viewName;
    Array.prototype.forEach.call(document.querySelectorAll('.nav-tab[data-view]'), function (tab) {
      tab.classList.toggle('is-active', tab.getAttribute('data-view') === viewName);
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-view-panel]'), function (panel) {
      panel.classList.toggle('is-hidden', panel.getAttribute('data-view-panel') !== viewName);
    });
    if (state.connected && state.directoryEnabled) {
      if (viewName === 'search') loadAnchors().catch(function () {});
      if (viewName === 'storage') loadQuarantineList().catch(function () {});
    }
  }
  function parseHash() {
    const raw = String(location.hash || '').replace(/^#\/?/, '');
    const parts = raw.split('/');
    const head = parts[0] || '';
    if (head === 'review') {
      if (parts[1]) {
        try { state.pendingSessionId = decodeURIComponent(parts[1]); } catch (e) { state.pendingSessionId = parts[1]; }
      }
      return 'review';
    }
    if (head === 'outbound' || head === 'search' || head === 'storage') return head;
    return 'review';
  }

  async function bootstrapSession(interactive) {
    if (interactive) {
      const tokenInput = byId('token-input');
      const typed = tokenInput ? String(tokenInput.value || '').trim() : '';
      if (typed) state.token = typed;
    }
    let res;
    try { res = await apiFetch('GET', '/api/session/bootstrap', undefined, { allowError: !interactive }); }
    catch (err) {
      res = { status: (err && err.status) || 0, ok: false, data: { error: { message: (err && err.message) || '连接失败' } } };
    }
    const statusNode = byId('conn-status');
    const hintNode = byId('auth-hint');
    if (!res.ok) {
      state.connected = false;
      if (statusNode) { statusNode.className = 'badge badge-muted'; statusNode.textContent = '未连接'; }
      if (hintNode) hintNode.textContent = '请输入会话令牌并点击连接';
      if (interactive) {
        state.token = '';
        showAlert((res.data && res.data.error && res.data.error.message) || '连接失败', 'error');
      }
      return false;
    }
    const data = res.data || {};
    state.token = data.session_token || state.token;
    state.connected = true;
    state.workspaces = Array.isArray(data.workspaces) ? data.workspaces : [];
    state.directoryEnabled = Boolean(data.directory_enabled);
    state.hasStateDir = Boolean(data.has_state_dir);
    const sel = byId('workspace-select');
    if (sel) {
      clearNode(sel);
      state.workspaces.forEach(function (ws, idx) {
        const opt = document.createElement('option');
        opt.value = String(idx);
        opt.textContent = workspaceLabel(idx);
        sel.appendChild(opt);
      });
      if (sel.options.length > 0) {
        let idx = Number(state.rootIndex);
        if (!Number.isFinite(idx) || idx < 0 || idx >= sel.options.length) idx = 0;
        state.rootIndex = idx;
        sel.value = String(idx);
      }
    }
    if (statusNode) { statusNode.className = 'badge badge-ok'; statusNode.textContent = '已连接'; }
    if (hintNode) hintNode.textContent = '会话已连接';
    const tokenInput = byId('token-input');
    if (tokenInput) tokenInput.value = '';
    showEl(byId('search-disabled-banner'), !state.directoryEnabled);
    showEl(byId('search-view-body'), state.directoryEnabled);
    showEl(byId('storage-disabled-banner'), !state.directoryEnabled);
    showEl(byId('storage-view-body'), state.directoryEnabled);
    try { await apiFetch('GET', '/api/workspace/summary', undefined, { allowError: true }); } catch (e) {}
    await loadSessions().catch(function () {});
    if (state.pendingSessionId) {
      const sid = state.pendingSessionId;
      state.pendingSessionId = '';
      await loadSessionDetail(sid).catch(function () {});
    }
    if (state.directoryEnabled) {
      if (state.activeView === 'search') await loadAnchors().catch(function () {});
      if (state.activeView === 'storage') await loadQuarantineList().catch(function () {});
    }
    return true;
  }

  async function runCompare() {
    const left = val('cmp-left-rel').trim();
    const right = val('cmp-right-rel').trim();
    const mode = val('cmp-mode').trim() || 'semantic';
    const out = byId('cmp-result');
    if (!out) return;
    if (!left || !right) { showAlert('请填写左右两侧文件路径', 'error'); return; }
    clearNode(out);
    try {
      const res = await apiFetch('POST', '/api/review/compare', {
        root_index: state.rootIndex, left_rel: left, right_rel: right, mode: mode
      });
      const d = res.data || {};
      if (typeof d.verdict !== 'string' || !Array.isArray(d.readable_changes)) {
        out.appendChild(el('div', 'alert-bar alert-error', '对比结果格式异常，请稍后重试'));
        return;
      }
      const semanticDegraded = (mode === 'semantic' && d.semantic_applicable === false);
      const head = el('div', 'result-head');
      if (d.verdict === 'same' && !semanticDegraded) {
        head.appendChild(el('span', 'badge badge-ok', d.verdict_label || '内容一致'));
      } else if (d.verdict === 'error') {
        head.appendChild(el('span', 'badge badge-error', d.verdict_label || '对比失败'));
      } else if (d.verdict === 'incomplete' || (d.verdict === 'same' && semanticDegraded)) {
        head.appendChild(el('span', 'badge badge-warn', d.verdict_label || '覆盖不完整'));
      } else {
        head.appendChild(el('span', 'badge badge-warn', d.verdict_label || '发现差异'));
      }
      if (semanticDegraded) head.appendChild(el('span', 'badge badge-warn', '降级对比'));
      out.appendChild(head);
      if (d.degraded_notice) out.appendChild(el('div', 'notice', String(d.degraded_notice)));
      renderKvGrid(out, [
        ['左侧文件指纹', shortFingerprint(d.left_revision)],
        ['右侧文件指纹', shortFingerprint(d.right_revision)],
        ['对比模式', labelMode(mode)],
        ['差异数', String(d.readable_changes.length) + (d.truncated ? '+' : '')]
      ]);
      const box = el('div', 'result-block');
      box.appendChild(el('div', 'block-title', '差异明细'));
      if (d.summary_text) box.appendChild(el('p', 'muted', String(d.summary_text)));
      d.readable_changes.forEach(function (chg) {
        const card = el('div', 'diff-item');
        const top = el('div', 'row-top');
        const kindCls = chg.kind === 'added' ? 'badge badge-ok' : (chg.kind === 'removed' ? 'badge badge-error' : 'badge badge-warn');
        top.appendChild(el('span', kindCls, labelChangeKind(chg.kind, chg.kind_label)));
        const loc = chg.location || formatLineLoc(chg.line_left, chg.line_right);
        top.appendChild(el('span', 'diff-loc muted', loc));
        const body = el('div', 'diff-change-body');
        if (chg.left_text !== null && chg.left_text !== undefined) {
          const ln = el('div', 'diff-line');
          ln.appendChild(el('span', 'muted', '旧：'));
          ln.appendChild(el('del', null, String(chg.left_text)));
          body.appendChild(ln);
        }
        if (chg.right_text !== null && chg.right_text !== undefined) {
          const ln = el('div', 'diff-line');
          ln.appendChild(el('span', 'muted', '新：'));
          ln.appendChild(el('ins', null, String(chg.right_text)));
          body.appendChild(ln);
        }
        if ((chg.left_text === null || chg.left_text === undefined) && (chg.right_text === null || chg.right_text === undefined)) {
          body.appendChild(el('div', 'muted', chg.note || '该项为非文本变更，无法逐行展示内容'));
        }
        card.appendChild(top);
        card.appendChild(body);
        box.appendChild(card);
      });
      if (d.readable_changes.length === 0) {
        box.appendChild(makeEmpty(d.verdict === 'same' ? '两份文件内容一致，未发现差异' : (d.summary_text || '未提取到差异明细')));
      }
      if (d.truncated === true) {
        box.appendChild(el('div', 'notice', '仅展示前 ' + String(d.readable_changes.length) + ' 处差异，其余变更已省略。'));
      }
      out.appendChild(box);
    } catch (err) {
      clearNode(out);
      out.appendChild(el('div', 'alert-bar alert-error', err.message));
      showAlert(err.message, 'error');
    }
  }

  function renderScene(container, scene) {
    if (!container) return;
    if (scene === null || scene === undefined || scene === '') { container.appendChild(makeEmpty('无场景信息')); return; }
    if (typeof scene === 'string' || typeof scene === 'number' || typeof scene === 'boolean') {
      container.appendChild(el('p', 'muted', String(scene)));
      return;
    }
    if (Array.isArray(scene)) {
      container.appendChild(el('p', 'muted', '条目数：' + String(scene.length)));
      if (!scene.length) return;
      const ul = el('ul', 'plain-list');
      scene.forEach(function (item) { ul.appendChild(el('li', null, sceneText(item))); });
      container.appendChild(ul);
      return;
    }
    if (typeof scene === 'object') {
      let shown = false;
      const title = scene.title || scene.name || '';
      if (title) { container.appendChild(el('div', 'block-title', String(title))); shown = true; }
      const summary = scene.summary || scene.description || scene.text || '';
      if (summary) { container.appendChild(el('p', 'muted', String(summary))); shown = true; }
      const items = Array.isArray(scene.items) ? scene.items : (Array.isArray(scene.entries) ? scene.entries : null);
      if (items) {
        container.appendChild(el('p', 'muted', '条目数：' + String(items.length)));
        if (items.length) {
          const ul = el('ul', 'plain-list');
          items.forEach(function (item) { ul.appendChild(el('li', null, sceneText(item))); });
          container.appendChild(ul);
        }
        return;
      }
      if (!shown) {
        const txt = sceneText(scene);
        if (txt && txt !== '-') container.appendChild(el('p', 'muted', txt));
        else container.appendChild(makeEmpty('无场景信息'));
      }
      return;
    }
    container.appendChild(el('p', 'muted', String(scene)));
  }
  function renderAnnotations(annData) {
    const list = byId('annotations-list');
    if (!list) return;
    clearNode(list);
    const items = Array.isArray(annData) ? annData : ((annData && Array.isArray(annData.annotations)) ? annData.annotations : []);
    if (!items.length) { list.appendChild(makeEmpty('暂无注释')); return; }
    items.forEach(function (a) {
      const card = el('div', 'annotation-item');
      const head = el('div', 'annotation-head');
      head.appendChild(el('span', 'badge badge-info', labelDecision(a.decision)));
      head.appendChild(el('span', 'badge badge-muted', labelTool(a.tool)));
      head.appendChild(el('span', (a.committed === true || a.is_committed === true) ? 'badge badge-ok' : 'badge badge-warn', (a.committed === true || a.is_committed === true) ? '已提交' : '草稿'));
      card.appendChild(head);
      const v = valueText(a.edited_value);
      card.appendChild(el('div', 'annotation-value', v || '(无修订取值)'));
      const ref = anchorText(a.anchor);
      if (a.ref || ref) card.appendChild(el('div', 'list-item-meta', '锚点：' + (a.ref ? String(a.ref) : ref)));
      if (a.note) card.appendChild(el('div', 'list-item-meta', '备注：' + String(a.note)));
      list.appendChild(card);
    });
  }
  async function loadSessions() {
    const list = byId('sessions-list');
    if (!list) return;
    clearNode(list);
    try {
      const res = await apiFetch('GET', '/api/review/sessions');
      const items = (res.data && (res.data.sessions || res.data.items)) || [];
      if (!items.length) { list.appendChild(makeEmpty('暂无会话')); return; }
      items.forEach(function (s) {
        const sid = s.session_id || s.id || s.sessionId || '';
        const row = el('div', 'list-item is-clickable');
        row.setAttribute('data-sid', sid);
        row.classList.toggle('is-selected', sid !== '' && sid === state.activeSessionId);
        row.appendChild(el('div', 'list-item-title', s.title || s.name || s.file || sid || '会话'));
        const parts = [];
        if (s.mode) parts.push(labelMode(s.mode));
        if (s.status) parts.push(labelStatus(s.status));
        if (s.created_at || s.createdAt) parts.push(String(s.created_at || s.createdAt));
        if (sid) parts.push(shortFingerprint(sid));
        row.appendChild(el('div', 'list-item-meta', parts.filter(Boolean).join(' · ')));
        if (sid) {
          makeRowInteractive(row, function () {
            loadSessionDetail(sid).catch(function (err) { showAlert((err && err.message) || '操作失败', 'error'); });
          });
        }
        list.appendChild(row);
      });
    } catch (err) {
      list.appendChild(el('div', 'alert-bar alert-error', err.message));
    }
  }
  async function loadSessionDetail(sid) {
    if (!sid) return;
    let res;
    try {
      res = await apiFetch('GET', '/api/review/session?id=' + encodeURIComponent(sid), undefined, { allowError: true });
    } catch (err) {
      showAlert((err && err.message) || '加载会话失败', 'error');
      return;
    }
    if (res.status === 404) {
      state.activeSessionId = '';
      const idNode = byId('ann-session-id');
      if (idNode) idNode.value = '';
      const metaNode = byId('session-meta');
      clearNode(metaNode);
      clearNode(byId('session-scene'));
      clearNode(byId('annotations-list'));
      showEl(byId('ticket-output'), false);
      const txt = byId('ticket-url-text');
      if (txt) txt.textContent = '';
      if (metaNode) metaNode.appendChild(makeEmpty('该审阅链接已失效或会话不存在，请重新获取链接'));
      showAlert('该审阅链接已失效或会话不存在，请重新获取链接', 'error');
      if (window.location.hash) {
        try { history.replaceState(null, '', window.location.pathname + window.location.search); }
        catch (e) { window.location.hash = ''; }
      }
      return;
    }
    if (!res.ok) {
      showAlert((res.data && res.data.error && res.data.error.message) || '加载会话失败', 'error');
      return;
    }
    const d = res.data || {};
    const sess = d.session || {};
    state.activeSessionId = d.session_id || sess.session_id || sid;
    const idNode = byId('ann-session-id');
    if (idNode) idNode.value = state.activeSessionId;
    const metaNode = byId('session-meta');
    clearNode(metaNode);
    renderKvGrid(metaNode, [
      ['会话', shortFingerprint(state.activeSessionId)],
      ['模式', labelMode(d.mode || sess.mode)],
      ['左侧', d.left_rel || sess.left_rel || '-'],
      ['右侧', d.right_rel || sess.right_rel || '-'],
      ['工作区', sess.workspace_label || workspaceLabel(state.rootIndex)],
      ['目标类型', labelTargetKind(sess.target_kind || d.target_kind)],
      ['状态', labelStatus(sess.status || d.status)]
    ]);
    const sceneNode = byId('session-scene');
    if (sceneNode) {
      clearNode(sceneNode);
      renderScene(sceneNode, d.scene !== undefined ? d.scene : sess.scene);
    }
    renderAnnotations(d.annotations !== undefined ? d.annotations : sess.annotations);
    Array.prototype.forEach.call(document.querySelectorAll('#sessions-list .list-item'), function (row) {
      row.classList.toggle('is-selected', row.getAttribute('data-sid') === state.activeSessionId);
    });
  }
  async function submitAnnotation() {
    const sidInput = val('ann-session-id').trim();
    const sid = sidInput || state.activeSessionId;
    if (!sid) { showAlert('请先选择会话', 'error'); return; }
    const tool = val('ann-tool').trim();
    const rawAnchor = val('ann-anchor').trim();
    const decision = val('ann-decision').trim();
    const editedRaw = val('ann-edited-value');
    const note = val('ann-note').trim();
    const commit = checked('ann-commit');
    if (!rawAnchor) { showAlert('请填写锚点', 'error'); return; }
    let anchor;
    if (rawAnchor.charAt(0) === '{' || rawAnchor.charAt(0) === '[') {
      try { anchor = JSON.parse(rawAnchor); }
      catch (e) { showAlert('锚点格式无效', 'error'); return; }
    } else {
      anchor = { ref: rawAnchor };
    }
    const payload = {
      session_id: sid, tool: tool || 'review', anchor: anchor,
      decision: decision || 'accept', commit: commit
    };
    if (editedRaw !== '') payload.edited_value = editedRaw;
    if (note) payload.note = note;
    try {
      const res = await apiFetch('POST', '/api/review/annotations', payload);
      const d = res.data || {};
      renderAnnotations(d.annotations !== undefined ? d.annotations : d);
      showAlert(commit ? (typeof d.committed_seq === 'number' ? '批注已提交（提交序号 #' + String(d.committed_seq) + '）' : '批注已提交') : (typeof d.draft_seq === 'number' ? '批注已暂存为草稿（草稿序号 #' + String(d.draft_seq) + '）' : '批注已暂存'), 'ok');
    } catch (err) {
      showAlert(err.message, 'error');
    }
  }
  async function issueTicket() {
    const sid = val('ann-session-id').trim() || state.activeSessionId;
    if (!sid) { showAlert('请先选择会话', 'error'); return; }
    try {
      const res = await apiFetch('POST', '/api/review/ticket', { session_id: sid });
      const d = res.data || {};
      const url = d.review_url || d.ticket_url || d.url || '';
      showEl(byId('ticket-output'), true);
      const txt = byId('ticket-url-text');
      if (txt) txt.textContent = url;
      showAlert('票据已生成', 'ok');
    } catch (err) {
      showAlert(err.message, 'error');
    }
  }
  async function copyTicket() {
    const txt = byId('ticket-url-text');
    const value = txt ? String(txt.textContent || '') : '';
    if (!value) { showAlert('暂无票据可复制', 'error'); return; }
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(value);
      } else {
        const ta = document.createElement('textarea');
        ta.value = value;
        ta.setAttribute('readonly', 'readonly');
        ta.className = 'clip-helper';
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand && document.execCommand('copy');
        document.body.removeChild(ta);
        if (!ok) throw new Error('复制失败');
      }
      showAlert('已复制到剪贴板', 'ok');
    } catch (err) {
      showAlert('复制失败，请手动复制', 'error');
    }
  }

  function clearWritebackPreview() {
    state.wbPending = null;
    showEl(byId('wb-preview-box'), false);
  }
  function captureWritebackForm() {
    return {
      root_index: state.rootIndex,
      rel_path: val('wb-rel-path').trim(),
      sheet_name: val('wb-sheet-name').trim(),
      cell_ref: val('wb-cell-ref').trim(),
      row_raw: val('wb-row'),
      col_raw: val('wb-col'),
      new_value: val('wb-new-value'),
      force_formula: checked('wb-force-formula'),
      clean_export_rel: val('wb-clean-export-rel').trim()
    };
  }
  async function previewWriteback() {
    clearWritebackPreview();
    const formSnap = captureWritebackForm();
    const relPath = formSnap.rel_path;
    if (!relPath) { showAlert('请填写目标文件相对路径', 'error'); return; }
    let row;
    let column;
    try {
      row = parseIndex(formSnap.row_raw);
      column = parseIndex(formSnap.col_raw);
      if (row === null && column !== null) throw new Error('填写列号时需同时填写行号');
      if (!formSnap.cell_ref && row === null) throw new Error('请填写单元格引用或行列号');
    } catch (err) {
      showAlert(err.message, 'error');
      return;
    }
    const edit = { new_value: formSnap.new_value, force_formula: formSnap.force_formula };
    if (formSnap.sheet_name) edit.sheet_name = formSnap.sheet_name;
    if (formSnap.cell_ref) edit.cell_ref = formSnap.cell_ref;
    if (row !== null) edit.row = row;
    if (column !== null) edit.column = column;
    const edits = [edit];
    const cleanRel = formSnap.clean_export_rel;
    const requestBody = { root_index: state.rootIndex, rel_path: relPath, edits: edits };
    if (cleanRel) requestBody.clean_export_rel = cleanRel;
    const res = await apiFetch('POST', '/api/review/writeback/preview', requestBody);
    const d = res.data || {};
    const pv = d.preview || {};
    const cleanExportRel = pv.clean_export_rel || cleanRel;
    const payload = {
      root_index: state.rootIndex,
      rel_path: pv.target_rel || relPath,
      edits: edits,
      expected_revision: pv.current_revision,
      confirm_token: d.confirm_token
    };
    if (cleanExportRel) payload.clean_export_rel = cleanExportRel;
    state.wbPending = { form: formSnap, payload: payload };
    const summary = byId('wb-preview-summary');
    if (summary) {
      clearNode(summary);
      const head = el('div', 'result-head');
      head.appendChild(el('span', 'badge badge-ok', '已签发一次性授权凭据'));
      summary.appendChild(head);
      renderKvGrid(summary, [
        ['目标工作区', workspaceLabel(state.rootIndex)],
        ['目标文件', pv.target_rel || relPath],
        ['当前文件指纹', shortFingerprint(pv.current_revision)],
        ['计划修改数', typeof pv.edit_count === 'number' ? String(pv.edit_count) : String(edits.length)],
        ['纯净副本路径', pv.clean_export_rel || cleanRel || '不导出']
      ]);
      const plan = Array.isArray(pv.plan_items) ? pv.plan_items : [];
      if (plan.length) {
        summary.appendChild(el('div', 'block-title', '计划项'));
        const ul = el('ul', 'plain-list');
        plan.forEach(function (item) { ul.appendChild(el('li', null, planText(item))); });
        summary.appendChild(ul);
      }
    }
    showEl(byId('wb-preview-box'), true);
  }
  async function applyWriteback() {
    const pending = state.wbPending;
    if (!pending || !pending.payload || !pending.payload.confirm_token) {
      showAlert('请先预演写回', 'error');
      return;
    }
    if (!sameSnapshot(captureWritebackForm(), pending.form)) {
      clearWritebackPreview();
      showAlert('参数或工作区已变更，请重新预演', 'error');
      return;
    }
    const resultNode = byId('wb-apply-result');
    clearNode(resultNode);
    try {
      const res = await apiFetch('POST', '/api/review/writeback/apply', pending.payload);
      const d = res.data || {};
      const r = d.result || d;
      const statusLabel = typeof d.status_label === 'string' && d.status_label !== '' ? d.status_label : (d.status ? labelStatus(d.status) : '');
      const appliedOk = typeof d.applied_count === 'number' && Number.isFinite(d.applied_count);
      const backupOk = typeof d.backup_created === 'boolean';
      if (!appliedOk || !backupOk || !statusLabel) {
        if (resultNode) resultNode.appendChild(el('div', 'alert-bar alert-warn', '结果未知，请刷新列表核对'));
      } else {
        if (resultNode) {
          const head = el('div', 'result-head');
          head.appendChild(el('span', 'badge badge-ok', statusLabel));
          resultNode.appendChild(head);
          renderKvGrid(resultNode, [
            ['状态', statusLabel],
            ['应用修改数', String(d.applied_count)],
            ['写前备份', d.backup_created ? '已创建' : '未创建'],
            ['事务阶段', labelPhase(r.phase)],
            ['写入前指纹', shortFingerprint(r.pre_revision)],
            ['写入后指纹', shortFingerprint(r.post_revision)],
            ['纯净副本', r.clean_export_rel || '未导出']
          ]);
        }
      }
    } catch (err) {
      if (resultNode) {
        clearNode(resultNode);
        resultNode.appendChild(el('div', 'alert-bar alert-error', (err && err.message) || '操作未完成，请刷新后核对磁盘状态'));
      }
      showAlert((err && err.message) || '操作失败', 'error');
    } finally {
      state.wbPending = null;
      showEl(byId('wb-preview-box'), false);
    }
  }

  async function runOutboundScan() {
    const relPath = val('ob-scan-rel').trim();
    const out = byId('ob-scan-result');
    if (!out) return;
    if (!relPath) { showAlert('请填写待检查文件路径', 'error'); return; }
    clearNode(out);
    try {
      const res = await apiFetch('POST', '/api/outbound/scan', { root_index: state.rootIndex, rel_path: relPath });
      const d = res.data || {};
      const report = d.report || d;
      const findings = Array.isArray(report.findings) ? report.findings : (Array.isArray(d.findings) ? d.findings : []);
      const coverageIncomplete = Boolean(d.coverage_incomplete || report.coverage_incomplete);
      const passed = d.passed !== undefined ? Boolean(d.passed) : (report.passed !== undefined ? Boolean(report.passed) : findings.length === 0);
      let badgeCls;
      let badgeText;
      if (coverageIncomplete) { badgeCls = 'badge badge-warn'; badgeText = '覆盖不完整，已拦截'; }
      else if (passed) { badgeCls = 'badge badge-ok'; badgeText = '安检通过'; }
      else { badgeCls = 'badge badge-error'; badgeText = '发现风险，已拦截'; }
      const head = el('div', 'result-head');
      head.appendChild(el('span', badgeCls, badgeText));
      out.appendChild(head);
      renderKvGrid(out, [
        ['目标文件', relPath],
        ['发现总数', String(d.total_findings != null ? d.total_findings : (report.total_findings != null ? report.total_findings : findings.length))],
        ['覆盖状态', coverageIncomplete ? '覆盖不完整' : '覆盖完整']
      ]);
      if (findings.length) {
        const rows = findings.map(function (f) {
          return [
            labelLeakCategory(f.category),
            labelSeverity(f.severity),
            f.location || '-',
            f.masked_excerpt || f.excerpt || '-'
          ];
        });
        out.appendChild(makeTable(['风险类别', '风险级别', '位置', '脱敏摘录'], rows));
      } else {
        out.appendChild(makeEmpty(coverageIncomplete ? '扫描覆盖不完整，未提取到风险项' : '未发现风险项'));
      }
    } catch (err) {
      clearNode(out);
      out.appendChild(el('div', 'alert-bar alert-error', err.message));
      showAlert(err.message, 'error');
    }
  }
  function clearSanitizePreview() {
    state.obPending = null;
    showEl(byId('ob-preview-box'), false);
  }
  function captureSanitizeForm() {
    return {
      root_index: state.rootIndex,
      input_rel: val('ob-in-rel').trim(),
      output_rel_raw: val('ob-out-rel').trim(),
      overwrite: checked('ob-overwrite')
    };
  }
  async function previewSanitize() {
    clearSanitizePreview();
    const formSnap = captureSanitizeForm();
    const inputRel = formSnap.input_rel;
    const outputRel = formSnap.output_rel_raw;
    const overwrite = formSnap.overwrite;
    if (!inputRel) { showAlert('请填写源文件相对路径', 'error'); return; }
    const requestBody = { root_index: state.rootIndex, input_rel: inputRel, overwrite: overwrite };
    if (outputRel) requestBody.output_rel = outputRel;
    const res = await apiFetch('POST', '/api/outbound/sanitize/preview', requestBody);
    const d = res.data || {};
    state.obPending = {
      form: formSnap,
      payload: {
        root_index: state.rootIndex,
        input_rel: d.input_rel || inputRel,
        output_rel: d.output_rel || outputRel,
        overwrite: overwrite,
        expected_revision: d.source_revision,
        confirm_token: d.confirm_token
      }
    };
    const summary = byId('ob-preview-summary');
    if (summary) {
      clearNode(summary);
      const head = el('div', 'result-head');
      head.appendChild(el('span', 'badge badge-ok', '已签发一次性授权凭据'));
      summary.appendChild(head);
      renderKvGrid(summary, [
        ['目标工作区', workspaceLabel(state.rootIndex)],
        ['源文件', d.input_rel || inputRel],
        ['导出路径', d.output_rel || outputRel || '-'],
        ['允许覆盖', overwrite ? '是' : '否'],
        ['源文件指纹', shortFingerprint(d.source_revision)]
      ]);
    }
    showEl(byId('ob-preview-box'), true);
  }
  async function applySanitize() {
    const pending = state.obPending;
    if (!pending || !pending.payload || !pending.payload.confirm_token) {
      showAlert('请先预演净化导出', 'error');
      return;
    }
    if (!sameSnapshot(captureSanitizeForm(), pending.form)) {
      clearSanitizePreview();
      showAlert('参数或工作区已变更，请重新预演', 'error');
      return;
    }
    const node = byId('ob-apply-result');
    clearNode(node);
    try {
      const res = await apiFetch('POST', '/api/outbound/sanitize/apply', pending.payload);
      const d = res.data || {};
      if (node) {
        const head = el('div', 'result-head');
        if (d.is_clean_export === true) {
          head.appendChild(el('span', 'badge badge-ok', '纯净副本已生成'));
        } else {
          head.appendChild(el('span', 'badge badge-warn', '外发复检未确认'));
        }
        node.appendChild(head);
        node.appendChild(el('p', 'notice', '原文件保持不变。'));
        renderKvGrid(node, [
          ['输出路径', d.output_rel || '-'],
          ['外发复检', d.is_clean_export === true ? '通过' : '未确认'],
          ['源文件指纹', shortFingerprint(d.source_revision)]
        ]);
      }
    } catch (err) {
      if (node) {
        clearNode(node);
        node.appendChild(el('div', 'alert-bar alert-error', (err && err.message) || '操作未完成，请刷新后核对磁盘状态'));
      }
      showAlert((err && err.message) || '操作失败', 'error');
    } finally {
      state.obPending = null;
      showEl(byId('ob-preview-box'), false);
    }
  }

  async function runSearch() {
    const q = val('search-query').trim();
    if (!q) { showAlert('请输入查询内容', 'error'); return; }
    const box = byId('search-result');
    const body = {
      query: q,
      include_deleted: checked('search-include-deleted'),
      include_old_values: checked('search-include-old'),
      limit: 50
    };
    try {
      const res = await apiFetch('POST', '/api/search/query', body);
      const data = res.data || {};
      hideAlert();
      clearNode(box);
      const hits = Array.isArray(data.hits) ? data.hits : [];
      const head = el('div', 'result-head');
      head.appendChild(el('span', 'muted', '命中 ' + (data.hit_count != null ? String(data.hit_count) : String(hits.length)) + ' 条'));
      if (data.truncated) head.appendChild(el('span', 'badge badge-warn', '结果已截断'));
      box.appendChild(head);
      if (!hits.length) { box.appendChild(makeEmpty('没有匹配结果')); return; }
      hits.forEach(function (h) {
        const row = el('div', 'list-item');
        const top = el('div', 'row-top');
        top.appendChild(el('span', 'mono', String(h.rel_path || h.path || '')));
        if (h.source) top.appendChild(el('span', 'badge badge-info', labelSource(h.source)));
        row.appendChild(top);
        if (h.snippet) row.appendChild(el('pre', 'snippet', String(h.snippet)));
        box.appendChild(row);
      });
    } catch (err) {
      clearNode(box);
      box.appendChild(el('div', 'alert-bar alert-error', err.message));
      showAlert(err.message, 'error');
    }
  }
  async function loadAnchors() {
    const box = byId('tm-anchors-list');
    if (!box) return;
    clearNode(box);
    box.appendChild(makeEmpty('正在加载历史锚点…'));
    let res;
    try { res = await apiFetch('GET', '/api/timemachine/anchors'); }
    catch (err) {
      clearNode(box);
      box.appendChild(el('div', 'alert-bar alert-error', err.message));
      showAlert(err.message, 'error');
      return;
    }
    const data = res.data || {};
    const items = Array.isArray(data.anchors) ? data.anchors : (Array.isArray(data) ? data : []);
    clearNode(box);
    if (!items.length) { box.appendChild(makeEmpty('暂无历史锚点')); return; }
    items.forEach(function (a) {
      const row = el('div', 'list-item is-clickable');
      const top = el('div', 'row-top');
      top.appendChild(el('span', 'mono', String(a.id || '')));
      top.appendChild(el('span', 'badge badge-info', labelTimelineKind(a.kind)));
      if (a.label) top.appendChild(el('span', 'badge badge-muted', String(a.label)));
      row.appendChild(top);
      const parts = [];
      if (a.project_name) parts.push(String(a.project_name));
      if (a.verified_object_count != null) parts.push(String(a.verified_object_count) + ' 个对象');
      parts.push(fmtBytes(a.total_bytes));
      parts.push(fmtTimestamp(a.created_unix_ms));
      row.appendChild(el('div', 'list-item-meta', parts.join(' · ')));
      makeRowInteractive(row, function () {
        const input = byId('tm-anchor-id');
        if (input) input.value = a.id || '';
        clearTmPreview();
        Array.prototype.forEach.call(box.querySelectorAll('.list-item'), function (n) { n.classList.remove('is-selected'); });
        row.classList.add('is-selected');
        if (input) input.dispatchEvent(new Event('input', { bubbles: true }));
      });
      box.appendChild(row);
    });
  }
  function clearTmPreview() {
    state.tmPending = null;
    showEl(byId('tm-preview-box'), false);
  }
  function captureTmForm() {
    return {
      root_index: state.rootIndex,
      anchor_id: val('tm-anchor-id').trim(),
      dest_rel: val('tm-dest-rel').trim(),
      scope: val('tm-scope') || 'full',
      prefix: val('tm-prefix').trim(),
      paths_text: val('tm-paths')
    };
  }
  function getCheckedConflictMap(listId) {
    const out = {};
    const list = byId(listId);
    if (!list) return out;
    Array.prototype.forEach.call(list.querySelectorAll('input[type="checkbox"]'), function (cb) {
      if (cb.checked) {
        const p = cb.getAttribute('data-path');
        const rev = cb.getAttribute('data-rev');
        if (p) out[p] = rev;
      }
    });
    return out;
  }
  function setTmButtons(blocked) {
    const auth = byId('btn-tm-authorize-preview');
    const restore = byId('btn-tm-restore');
    if (blocked) {
      if (restore) {
        restore.classList.add('is-hidden');
        restore.disabled = true;
        restore.setAttribute('data-locked', '1');
      }
      showEl(auth, true);
    } else {
      if (auth) auth.classList.add('is-hidden');
      if (restore) {
        restore.classList.remove('is-hidden');
        restore.disabled = false;
        restore.setAttribute('data-locked', '0');
      }
    }
  }
  async function previewTimemachine(fromAuthorizeBtn) {
    const formSnap = captureTmForm();
    const anchorId = formSnap.anchor_id;
    if (!anchorId) { showAlert('请填写或选择历史锚点标识', 'error'); return; }
    let selectedConflicts = {};
    if (state.tmPending && sameSnapshot(state.tmPending.form, formSnap)) {
      selectedConflicts = getCheckedConflictMap('tm-conflicts-list');
    }
    if (fromAuthorizeBtn && Object.keys(selectedConflicts).length === 0) {
      showAlert('请先勾选需要授权覆盖的冲突文件', 'error');
      return;
    }
    clearTmPreview();
    const scope = formSnap.scope;
    const selectedPaths = parseLines(formSnap.paths_text);
    const body = { root_index: state.rootIndex, anchor_id: anchorId, scope: scope };
    if (formSnap.dest_rel) body.dest_rel = formSnap.dest_rel;
    if (scope === 'subtree') body.prefix = formSnap.prefix;
    if (scope === 'selected') body.paths = selectedPaths;
    if (Object.keys(selectedConflicts).length > 0) body.expected_revisions = selectedConflicts;
    const res = await apiFetch('POST', '/api/timemachine/preview', body);
    const data = res.data || {};
    hideAlert();
    const pv = data.preview || {};
    const conflicts = data.conflict_revisions || {};
    const conflictKeys = Object.keys(conflicts);
    const blocked = Boolean(data.blocked) || !data.confirm_token;
    state.tmPending = {
      form: formSnap,
      payload: Object.assign({}, body, { confirm_token: data.confirm_token || null }),
      authorized_revisions: Object.assign({}, selectedConflicts),
      conflict_revisions: conflicts,
      blocked: blocked
    };
    const sum = byId('tm-preview-summary');
    if (sum) {
      clearNode(sum);
      const head = el('div', 'result-head');
      if (blocked) head.appendChild(el('span', 'badge badge-warn', '存在冲突，请勾选授权覆盖并重新生成确认'));
      else head.appendChild(el('span', 'badge badge-ok', '已签发一次性授权凭据'));
      sum.appendChild(head);
      const summaryRows = [
        ['目标工作区', workspaceLabel(state.rootIndex)],
        ['历史锚点', anchorId],
        ['恢复目标', formSnap.dest_rel || '工作区根目录'],
        ['恢复范围', labelScope(scope)]
      ];
      if (scope === 'subtree') {
        summaryRows.push(['子树前缀', formSnap.prefix || '（未填写）']);
      }
      if (scope === 'selected') {
        summaryRows.push(['选定路径', selectedPaths.length ? selectedPaths.join('、') : '（未填写）']);
      }
      summaryRows.push(
        ['计划恢复文件数', typeof pv.file_count === 'number' ? String(pv.file_count) : '未知'],
        ['预计写入空间', fmtBytes(pv.required_bytes)],
        ['冲突文件数', String(conflictKeys.length)]
      );
      renderKvGrid(sum, summaryRows);
      if (Array.isArray(pv.blocking_reasons) && pv.blocking_reasons.length) {
        const ul = el('ul', 'plain-list');
        pv.blocking_reasons.forEach(function (r) { ul.appendChild(el('li', null, planText(r))); });
        sum.appendChild(ul);
      }
    }
    const cl = byId('tm-conflicts-list');
    if (cl) {
      clearNode(cl);
      if (!conflictKeys.length) {
        cl.appendChild(makeEmpty('没有冲突'));
      } else {
        conflictKeys.forEach(function (p) {
          const row = el('label', 'check-row conflict-item');
          const cb = document.createElement('input');
          cb.type = 'checkbox';
          cb.checked = (!blocked && selectedConflicts[p] === conflicts[p]);
          cb.setAttribute('data-path', p);
          cb.setAttribute('data-rev', String(conflicts[p]));
          cb.addEventListener('change', function () {
            if (state.tmPending && !state.tmPending.blocked) {
              state.tmPending.payload.confirm_token = null;
              state.tmPending.blocked = true;
            }
            setTmButtons(true);
          });
          row.appendChild(cb);
          row.appendChild(el('span', 'mono', p));
          row.appendChild(el('span', 'badge badge-warn', '文件指纹 ' + shortFingerprint(conflicts[p])));
          cl.appendChild(row);
        });
      }
    }
    setTmButtons(blocked);
    showEl(byId('tm-preview-box'), true);
  }
  async function applyTimemachine() {
    const pending = state.tmPending;
    if (!pending || pending.blocked || !pending.payload || !pending.payload.confirm_token) {
      showAlert('请先完成恢复预演并确认无冲突', 'error');
      return;
    }
    if (!sameSnapshot(captureTmForm(), pending.form) ||
      !sameSnapshot(getCheckedConflictMap('tm-conflicts-list'), pending.authorized_revisions)) {
      clearTmPreview();
      showAlert('参数或工作区已变更，请重新预演', 'error');
      return;
    }
    const box = byId('tm-restore-result');
    clearNode(box);
    try {
      const res = await apiFetch('POST', '/api/timemachine/restore', pending.payload);
      const data = res.data || {};
      const statusLabel = typeof data.status_label === 'string' && data.status_label !== '' ? data.status_label : (data.status ? labelStatus(data.status) : '');
      const bytesUnmeasured = data.bytes_measured === false || data.total_bytes === null;
      const bytesValid = data.bytes_measured !== false && typeof data.total_bytes === 'number' && Number.isFinite(data.total_bytes);
      const valid = typeof data.restored_count === 'number' && Number.isFinite(data.restored_count) &&
        (bytesUnmeasured || bytesValid) && Boolean(statusLabel);
      if (!valid) {
        if (box) box.appendChild(el('div', 'alert-bar alert-warn', '结果未知，请刷新列表核对'));
      } else {
        if (box) {
          const head = el('div', 'result-head');
          head.appendChild(el('span', 'badge badge-ok', statusLabel));
          box.appendChild(head);
          renderKvGrid(box, [
            ['恢复文件数', String(data.restored_count)],
            ['写入字节', bytesValid ? fmtBytes(data.total_bytes) : '未测得'],
            ['跳过文件数', typeof data.skipped_count === 'number' && Number.isFinite(data.skipped_count) ? String(data.skipped_count) : '-'],
            ['冲突文件数', typeof data.conflict_count === 'number' && Number.isFinite(data.conflict_count) ? String(data.conflict_count) : '-'],
            ['状态', statusLabel]
          ]);
        }
      }
    } catch (err) {
      if (box) {
        clearNode(box);
        box.appendChild(el('div', 'alert-bar alert-error', (err && err.message) || '操作未完成，请刷新后核对磁盘状态'));
      }
      showAlert((err && err.message) || '操作失败', 'error');
    } finally {
      state.tmPending = null;
      showEl(byId('tm-preview-box'), false);
    }
  }

  function bucketBytes(b) {
    if (b === null || b === undefined) return 0;
    if (typeof b === 'number') return b;
    if (typeof b.bytes === 'number') return b.bytes;
    if (typeof b.total_bytes === 'number') return b.total_bytes;
    if (typeof b.size_bytes === 'number') return b.size_bytes;
    return 0;
  }
  function bucketCount(b) {
    if (b && typeof b === 'object') {
      if (typeof b.count === 'number') return b.count;
      if (typeof b.file_count === 'number') return b.file_count;
      if (typeof b.number === 'number') return b.number;
    }
    return null;
  }
  function memberInfo(m) {
    if (Array.isArray(m)) return { rel: String(m[0] || ''), disp: String(m[1] || '') };
    if (m && typeof m === 'object') {
      const disp = m.disposition !== undefined ? m.disposition : (m.status !== undefined ? m.status : '');
      return { rel: String(m.rel_path || m.path || ''), disp: String(disp || '') };
    }
    return { rel: String(m || ''), disp: '' };
  }
  async function runStorageScan() {
    const relDir = val('st-rel-dir').trim();
    const box = byId('st-scan-result');
    if (!box) return;
    const body = { root_index: state.rootIndex };
    if (relDir) body.rel_dir = relDir;
    try {
      const res = await apiFetch('POST', '/api/storage/scan', body);
      const data = res.data || {};
      const report = data.report || data;
      clearNode(box);
      const buckets = report.buckets || {};
      const grid = el('div', 'metric-grid');
      [
        ['clearable', '可清理'],
        ['keep', '保留保护'],
        ['history', '历史记录'],
        ['work', '工作区文件'],
        ['unknown', '未分类']
      ].forEach(function (d) {
        const b = buckets[d[0]];
        const card = el('div', 'metric-card');
        card.appendChild(el('div', 'metric-label', d[1]));
        card.appendChild(el('div', 'metric-value', fmtBytes(bucketBytes(b))));
        const c = bucketCount(b);
        if (c != null) card.appendChild(el('div', 'metric-sub', String(c) + ' 个文件'));
        grid.appendChild(card);
      });
      box.appendChild(grid);
      const head = el('div', 'result-head');
      head.appendChild(el('span', 'badge badge-muted', '扫描总量 ' + fmtBytes(report.total_scanned_bytes != null ? report.total_scanned_bytes : 0)));
      head.appendChild(el('span', 'badge badge-warn', '预计可回收 ' + fmtBytes(report.estimated_reclaimable_bytes != null ? report.estimated_reclaimable_bytes : 0)));
      box.appendChild(head);
      if (report.concise_next_step) box.appendChild(el('div', 'notice', String(report.concise_next_step)));
    } catch (err) {
      clearNode(box);
      box.appendChild(el('div', 'alert-bar alert-error', err.message));
      showAlert(err.message, 'error');
    }
  }
  function invalidateStagePreview() {
    state.qStagePending = null;
    showEl(byId('q-stage-preview-box'), false);
  }
  async function runStorageDup() {
    const relDir = val('st-rel-dir').trim();
    const box = byId('st-dup-result');
    if (!box) return;
    const body = { root_index: state.rootIndex, min_bytes: 1 };
    if (relDir) body.rel_dir = relDir;
    try {
      const res = await apiFetch('POST', '/api/storage/dup', body);
      const data = res.data || {};
      clearNode(box);
      const groups = Array.isArray(data.groups) ? data.groups : [];
      const coverageIncomplete = Boolean(data.coverage_incomplete || data.complete === false || data.walk_complete === false);
      let sumMin = 0;
      let sumMax = 0;
      groups.forEach(function (g) {
        if (!g) return;
        sumMin += Number(g.reclaimable_min_bytes) || 0;
        sumMax += Number(g.reclaimable_max_bytes) || 0;
      });
      const minBytes = (Number(data.reclaimable_min_bytes) || 0) > 0 ? data.reclaimable_min_bytes : sumMin;
      const maxBytes = (Number(data.reclaimable_max_bytes) || 0) > 0 ? data.reclaimable_max_bytes : sumMax;
      const head = el('div', 'result-head');
      head.appendChild(el('span', 'muted', '重复组 ' + (data.group_count != null ? String(data.group_count) : String(groups.length)) + ' 个'));
      head.appendChild(el('span', 'badge badge-warn', '可回收 ' + fmtRange(minBytes, maxBytes)));
      if (coverageIncomplete) head.appendChild(el('span', 'badge badge-warn', '覆盖不完整'));
      box.appendChild(head);
      if (coverageIncomplete) {
        box.appendChild(el('div', 'notice', data.coverage_notice || '目录遍历或读取受限，本次查重覆盖不完整，结果仅供参考。'));
      }
      if (!groups.length) { box.appendChild(makeEmpty('没有发现重复文件')); return; }
      groups.forEach(function (g) {
        const members = Array.isArray(g.members) ? g.members : [];
        const retained = String(g.retained_original || '');
        const copies = g.copy_count != null ? g.copy_count : Math.max(0, members.length - 1);
        const group = el('div', 'dup-group');
        const header = el('div', 'dup-group-header');
        header.appendChild(el('span', 'mono', '保留原件：' + retained));
        header.appendChild(el('span', 'badge badge-muted', '副本 ' + String(copies) + ' 份'));
        header.appendChild(el('span', 'badge badge-warn', fmtRange(g.reclaimable_min_bytes, g.reclaimable_max_bytes)));
        const membersBox = el('div', 'dup-group-members is-hidden');
        members.forEach(function (m) {
          const info = memberInfo(m);
          const row = el('div', 'dup-member');
          row.appendChild(el('span', 'mono', info.rel));
          row.appendChild(el('span', 'badge badge-muted', labelDisposition(info.disp)));
          membersBox.appendChild(row);
        });
        const toggle = el('button', 'btn btn-mini', '展开成员');
        toggle.type = 'button';
        toggle.addEventListener('click', function () {
          const hidden = membersBox.classList.toggle('is-hidden');
          toggle.textContent = hidden ? '展开成员' : '收起成员';
        });
        const fill = el('button', 'btn btn-mini', '填入隔离区');
        fill.type = 'button';
        fill.addEventListener('click', function () {
          const ta = byId('q-stage-paths');
          const cur = parseLines(ta ? ta.value : '');
          members.forEach(function (m) {
            const info = memberInfo(m);
            if (!info.rel || isRetainedMember(info.rel, info.disp, retained)) return;
            if (cur.indexOf(info.rel) < 0) cur.push(info.rel);
          });
          setLines('q-stage-paths', cur);
          invalidateStagePreview();
          if (ta) ta.dispatchEvent(new Event('input', { bubbles: true }));
          showAlert('已填入隔离区候选路径', 'info');
        });
        header.appendChild(toggle);
        header.appendChild(fill);
        group.appendChild(header);
        group.appendChild(membersBox);
        box.appendChild(group);
      });
    } catch (err) {
      clearNode(box);
      box.appendChild(el('div', 'alert-bar alert-error', err.message));
      showAlert(err.message, 'error');
    }
  }
  function getSelectedQuarantinePaths() {
    const out = [];
    const list = byId('q-entries-list');
    if (!list) return out;
    Array.prototype.forEach.call(list.querySelectorAll('input[type="checkbox"][data-q-rel]'), function (cb) {
      if (cb.checked) out.push(cb.getAttribute('data-q-rel'));
    });
    return out;
  }
  async function loadQuarantineList() {
    const list = byId('q-entries-list');
    let res;
    try {
      res = await apiFetch('GET', '/api/quarantine/list?root_index=' + encodeURIComponent(String(state.rootIndex)));
    } catch (err) {
      const summary = byId('q-summary');
      clearNode(summary);
      if (list) {
        clearNode(list);
        list.appendChild(el('div', 'alert-bar alert-error', err.message));
      }
      showAlert(err.message, 'error');
      return;
    }
    const data = res.data || {};
    const entries = Array.isArray(data.entries) ? data.entries : (Array.isArray(data.items) ? data.items : (Array.isArray(data) ? data : []));
    const summary = byId('q-summary');
    clearNode(summary);
    renderKvGrid(summary, [
      ['已隔离条目', data.active_count != null ? String(data.active_count) : String(entries.length)],
      ['占用字节', fmtBytes(data.total_bytes != null ? data.total_bytes : 0)]
    ]);
    if (!list) return;
    clearNode(list);
    if (!entries.length) { list.appendChild(makeEmpty('隔离区为空')); return; }
    entries.forEach(function (e) {
      const rel = String(e.rel_path || e.path || '');
      const row = el('label', 'check-row');
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.setAttribute('data-q-rel', rel);
      row.appendChild(cb);
      row.appendChild(el('span', 'mono', rel));
      row.appendChild(el('span', 'badge badge-muted', fmtBytes(e.bytes)));
      const orig = e.original_rel_path || e.original_path;
      if (orig) row.appendChild(el('span', 'muted', '原位置：' + String(orig)));
      list.appendChild(row);
    });
  }
  function clearQuarantinePreviews() {
    state.qStagePending = null;
    state.qRestorePending = null;
    state.qPurgePending = null;
    showEl(byId('q-stage-preview-box'), false);
    showEl(byId('q-restore-preview-box'), false);
    showEl(byId('q-purge-preview-box'), false);
  }
  function captureStageForm() {
    return { root_index: state.rootIndex, paths_text: val('q-stage-paths') };
  }
  async function previewQuarantineStage() {
    invalidateStagePreview();
    const formSnap = captureStageForm();
    const paths = parseLines(formSnap.paths_text);
    if (!paths.length) { showAlert('请填写待移入隔离区的路径', 'error'); return; }
    const res = await apiFetch('POST', '/api/quarantine/preview', {
      action: 'stage', root_index: state.rootIndex, paths: paths
    });
    const data = res.data || {};
    state.qStagePending = {
      form: formSnap,
      payload: {
        root_index: state.rootIndex,
        paths: Array.isArray(data.paths) ? data.paths : paths,
        manifest_digest: data.manifest_digest,
        confirm_token: data.confirm_token
      }
    };
    const sum = byId('q-stage-preview-summary');
    if (sum) {
      clearNode(sum);
      const head = el('div', 'result-head');
      head.appendChild(el('span', 'badge badge-ok', '已签发一次性授权凭据'));
      sum.appendChild(head);
      renderKvGrid(sum, [
        ['目标工作区', workspaceLabel(state.rootIndex)],
        ['动作', '移入隔离区'],
        ['计划移入条目数', data.item_count != null ? String(data.item_count) : String(paths.length)],
        ['占用字节', fmtBytes(data.total_bytes)]
      ]);
      if (data.coverage_notice) sum.appendChild(el('div', 'notice', String(data.coverage_notice)));
    }
    showEl(byId('q-stage-preview-box'), true);
  }
  async function applyQuarantineStage() {
    const pending = state.qStagePending;
    if (!pending || !pending.payload || !pending.payload.confirm_token) {
      showAlert('请先预演移入隔离区', 'error');
      return;
    }
    if (!sameSnapshot(captureStageForm(), pending.form)) {
      invalidateStagePreview();
      showAlert('参数或工作区已变更，请重新预演', 'error');
      return;
    }
    const box = byId('q-stage-result');
    clearNode(box);
    try {
      const res = await apiFetch('POST', '/api/quarantine/stage', pending.payload);
      const data = res.data || {};
      const statusLabel = typeof data.status_label === 'string' && data.status_label !== '' ? data.status_label : (data.status ? labelStatus(data.status) : '');
      const valid = typeof data.staged_count === 'number' && Number.isFinite(data.staged_count) &&
        typeof data.total_bytes === 'number' && Number.isFinite(data.total_bytes) && Boolean(statusLabel);
      if (!valid) {
        if (box) box.appendChild(el('div', 'alert-bar alert-warn', '结果未知，请刷新列表核对'));
      } else {
        if (box) {
          const head = el('div', 'result-head');
          head.appendChild(el('span', 'badge badge-ok', statusLabel));
          box.appendChild(head);
          renderKvGrid(box, [
            ['已移入条目数', String(data.staged_count)],
            ['占用字节', fmtBytes(data.total_bytes)],
            ['状态', statusLabel]
          ]);
        }
      }
    } catch (err) {
      if (box) {
        clearNode(box);
        box.appendChild(el('div', 'alert-bar alert-error', (err && err.message) || '操作未完成，请刷新后核对磁盘状态'));
      }
      showAlert((err && err.message) || '操作失败', 'error');
    } finally {
      state.qStagePending = null;
      showEl(byId('q-stage-preview-box'), false);
      await loadQuarantineList().catch(function () {});
    }
  }
  function captureQuarantineSelForm() {
    const selected = getSelectedQuarantinePaths().slice().sort();
    return { root_index: state.rootIndex, selected_key: selected.join('\n') };
  }
  function setQRestoreButtons(blocked) {
    const auth = byId('btn-q-restore-authorize-preview');
    const apply = byId('btn-q-restore-apply');
    if (blocked) {
      if (apply) {
        apply.classList.add('is-hidden');
        apply.disabled = true;
        apply.setAttribute('data-locked', '1');
      }
      showEl(auth, true);
    } else {
      if (auth) auth.classList.add('is-hidden');
      if (apply) {
        apply.classList.remove('is-hidden');
        apply.disabled = false;
        apply.setAttribute('data-locked', '0');
      }
    }
  }
  async function previewQuarantineRestore(fromAuthorizeBtn) {
    const formSnap = captureQuarantineSelForm();
    const selected = getSelectedQuarantinePaths();
    let selectedConflicts = {};
    if (state.qRestorePending && sameSnapshot(state.qRestorePending.form, formSnap)) {
      selectedConflicts = getCheckedConflictMap('q-restore-conflicts-list');
    }
    if (fromAuthorizeBtn && Object.keys(selectedConflicts).length === 0) {
      showAlert('请先勾选需要授权覆盖的冲突文件', 'error');
      return;
    }
    state.qRestorePending = null;
    showEl(byId('q-restore-preview-box'), false);
    const body = { action: 'restore', root_index: state.rootIndex };
    if (selected.length) body.paths = selected;
    if (Object.keys(selectedConflicts).length > 0) body.expected_revisions = selectedConflicts;
    const res = await apiFetch('POST', '/api/quarantine/preview', body);
    const data = res.data || {};
    const targets = Array.isArray(data.targets) ? data.targets : [];
    const blocked = Boolean(data.blocked) || !data.confirm_token;
    const conflicts = data.conflict_revisions || {};
    const payload = { root_index: state.rootIndex, confirm_token: data.confirm_token || null };
    if (selected.length) payload.paths = selected;
    if (Object.keys(selectedConflicts).length > 0) payload.expected_revisions = selectedConflicts;
    state.qRestorePending = {
      form: formSnap,
      payload: payload,
      authorized_revisions: Object.assign({}, selectedConflicts),
      conflict_revisions: conflicts,
      blocked: blocked,
      targets: targets
    };
    const sum = byId('q-restore-preview-summary');
    if (sum) {
      clearNode(sum);
      const head = el('div', 'result-head');
      if (blocked) head.appendChild(el('span', 'badge badge-warn', '存在冲突，请勾选授权覆盖并重新生成确认'));
      else head.appendChild(el('span', 'badge badge-ok', '已签发一次性授权凭据'));
      sum.appendChild(head);
      renderKvGrid(sum, [
        ['目标工作区', workspaceLabel(state.rootIndex)],
        ['还原范围', selected.length ? ('所选 ' + selected.length + ' 项') : '全部'],
        ['待还原目标数', String(targets.length)],
        ['冲突文件数', String(Object.keys(conflicts).length)]
      ]);
    }
    const cl = byId('q-restore-conflicts-list');
    if (cl) {
      clearNode(cl);
      const keys = Object.keys(conflicts);
      if (!keys.length) {
        cl.appendChild(makeEmpty('没有冲突，可直接还原'));
      } else {
        keys.forEach(function (p) {
          const row = el('label', 'check-row conflict-item');
          const cb = document.createElement('input');
          cb.type = 'checkbox';
          cb.checked = (!blocked && selectedConflicts[p] === conflicts[p]);
          cb.setAttribute('data-path', p);
          cb.setAttribute('data-rev', String(conflicts[p]));
          cb.addEventListener('change', function () {
            if (state.qRestorePending && !state.qRestorePending.blocked) {
              state.qRestorePending.payload.confirm_token = null;
              state.qRestorePending.blocked = true;
            }
            setQRestoreButtons(true);
          });
          row.appendChild(cb);
          row.appendChild(el('span', 'mono', p));
          row.appendChild(el('span', 'badge badge-warn', '文件指纹 ' + shortFingerprint(conflicts[p])));
          cl.appendChild(row);
        });
      }
    }
    setQRestoreButtons(blocked);
    showEl(byId('q-restore-preview-box'), true);
  }
  async function applyQuarantineRestore() {
    const pending = state.qRestorePending;
    if (!pending || pending.blocked || !pending.payload || !pending.payload.confirm_token) {
      showAlert('请先完成还原预演并确认无冲突', 'error');
      return;
    }
    if (!sameSnapshot(captureQuarantineSelForm(), pending.form) ||
      !sameSnapshot(getCheckedConflictMap('q-restore-conflicts-list'), pending.authorized_revisions)) {
      state.qRestorePending = null;
      showEl(byId('q-restore-preview-box'), false);
      showAlert('参数或工作区已变更，请重新预演', 'error');
      return;
    }
    const box = byId('q-action-result');
    clearNode(box);
    try {
      const res = await apiFetch('POST', '/api/quarantine/restore', pending.payload);
      const data = res.data || {};
      const statusLabel = typeof data.status_label === 'string' && data.status_label !== '' ? data.status_label : (data.status ? labelStatus(data.status) : '');
      const valid = typeof data.restored_count === 'number' && Number.isFinite(data.restored_count) &&
        typeof data.total_bytes === 'number' && Number.isFinite(data.total_bytes) &&
        typeof data.skipped_count === 'number' && Number.isFinite(data.skipped_count) && Boolean(statusLabel);
      if (!valid) {
        if (box) box.appendChild(el('div', 'alert-bar alert-warn', '结果未知，请刷新列表核对'));
      } else {
        if (box) {
          const head = el('div', 'result-head');
          head.appendChild(el('span', 'badge badge-ok', statusLabel));
          box.appendChild(head);
          renderKvGrid(box, [
            ['已还原条目数', String(data.restored_count)],
            ['占用字节', fmtBytes(data.total_bytes)],
            ['跳过条目数', String(data.skipped_count)],
            ['状态', statusLabel]
          ]);
        }
      }
    } catch (err) {
      if (box) {
        clearNode(box);
        box.appendChild(el('div', 'alert-bar alert-error', (err && err.message) || '操作未完成，请刷新后核对磁盘状态'));
      }
      showAlert((err && err.message) || '操作失败', 'error');
    } finally {
      state.qRestorePending = null;
      showEl(byId('q-restore-preview-box'), false);
      await loadQuarantineList().catch(function () {});
    }
  }
  async function previewQuarantinePurge() {
    state.qPurgePending = null;
    showEl(byId('q-purge-preview-box'), false);
    const formSnap = captureQuarantineSelForm();
    const selected = getSelectedQuarantinePaths();
    const body = { action: 'purge', root_index: state.rootIndex };
    if (selected.length) body.paths = selected;
    const res = await apiFetch('POST', '/api/quarantine/preview', body);
    const data = res.data || {};
    const itemCount = data.plan && Array.isArray(data.plan.items) ? data.plan.items.length : null;
    const payload = { root_index: state.rootIndex, plan_token: data.plan_token, confirm_token: data.confirm_token };
    if (selected.length) payload.paths = selected;
    state.qPurgePending = {
      form: formSnap,
      payload: payload,
      item_count: itemCount,
      total_bytes: data.total_bytes
    };
    const sum = byId('q-purge-preview-summary');
    if (sum) {
      clearNode(sum);
      const head = el('div', 'result-head');
      head.appendChild(el('span', 'badge badge-ok', '已签发一次性授权凭据'));
      sum.appendChild(head);
      renderKvGrid(sum, [
        ['目标工作区', workspaceLabel(state.rootIndex)],
        ['清除范围', selected.length ? ('所选 ' + selected.length + ' 项') : '全部'],
        ['待清除条目数', itemCount != null ? String(itemCount) : '-'],
        ['逻辑字节', fmtBytes(data.total_bytes)]
      ]);
    }
    showEl(byId('q-purge-preview-box'), true);
  }
  async function applyQuarantinePurge() {
    const pending = state.qPurgePending;
    if (!pending || !pending.payload || !pending.payload.confirm_token) {
      showAlert('请先预演清空隔离区', 'error');
      return;
    }
    if (!sameSnapshot(captureQuarantineSelForm(), pending.form)) {
      state.qPurgePending = null;
      showEl(byId('q-purge-preview-box'), false);
      showAlert('参数或工作区已变更，请重新预演', 'error');
      return;
    }
    const box = byId('q-action-result');
    clearNode(box);
    try {
      const res = await apiFetch('POST', '/api/quarantine/purge', pending.payload);
      const data = res.data || {};
      const statusLabel = typeof data.status_label === 'string' && data.status_label !== '' ? data.status_label : (data.status ? labelStatus(data.status) : '');
      const deltaUnmeasured = data.volume_free_delta_measured === false || data.volume_free_delta_bytes === null;
      const deltaValid = data.volume_free_delta_measured !== false && typeof data.volume_free_delta_bytes === 'number' && Number.isFinite(data.volume_free_delta_bytes);
      const valid = typeof data.purged_count === 'number' && Number.isFinite(data.purged_count) &&
        typeof data.deleted_logical_bytes === 'number' && Number.isFinite(data.deleted_logical_bytes) &&
        typeof data.freed_allocated_bytes === 'number' && Number.isFinite(data.freed_allocated_bytes) &&
        (deltaUnmeasured || deltaValid) &&
        Boolean(statusLabel);
      if (!valid) {
        if (box) box.appendChild(el('div', 'alert-bar alert-warn', '结果未知，请刷新列表核对'));
      } else {
        if (box) {
          const head = el('div', 'result-head');
          head.appendChild(el('span', 'badge badge-ok', statusLabel));
          box.appendChild(head);
          renderKvGrid(box, [
            ['已清除条目数', String(data.purged_count)],
            ['逻辑删除字节', fmtBytes(data.deleted_logical_bytes)],
            ['实际释放分配空间', fmtBytes(data.freed_allocated_bytes)],
            ['卷可用空间变化', deltaValid ? fmtBytes(data.volume_free_delta_bytes) : '未测得'],
            ['状态', statusLabel]
          ]);
        }
      }
    } catch (err) {
      if (box) {
        clearNode(box);
        box.appendChild(el('div', 'alert-bar alert-error', (err && err.message) || '操作未完成，请刷新后核对磁盘状态'));
      }
      showAlert((err && err.message) || '操作失败', 'error');
    } finally {
      state.qPurgePending = null;
      showEl(byId('q-purge-preview-box'), false);
      await loadQuarantineList().catch(function () {});
    }
  }

  function clearSessionState() {
    state.activeSessionId = '';
    state.pendingSessionId = '';
    const idNode = byId('ann-session-id');
    if (idNode) idNode.value = '';
    clearNode(byId('sessions-list'));
    clearNode(byId('session-meta'));
    clearNode(byId('session-scene'));
    clearNode(byId('annotations-list'));
    showEl(byId('ticket-output'), false);
    const txt = byId('ticket-url-text');
    if (txt) txt.textContent = '';
  }
  function bindEvents() {
    const ws = byId('workspace-select');
    if (ws) {
      ws.addEventListener('change', function () {
        state.rootIndex = Number(ws.value) || 0;
        clearWritebackPreview();
        clearSanitizePreview();
        clearTmPreview();
        clearQuarantinePreviews();
        clearSessionState();
        if (state.connected) {
          loadSessions().catch(function () {});
          if (state.directoryEnabled && state.activeView === 'search') loadAnchors().catch(function () {});
          if (state.directoryEnabled && state.activeView === 'storage') loadQuarantineList().catch(function () {});
        }
      });
    }
    Array.prototype.forEach.call(document.querySelectorAll('.nav-tab'), function (tab) {
      tab.addEventListener('click', function () {
        const view = tab.getAttribute('data-view') || tab.getAttribute('data-tab') || '';
        if (view) switchView(view);
      });
    });
    const tokenInput = byId('token-input');
    if (tokenInput) {
      tokenInput.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter') {
          ev.preventDefault();
          runSafe(function () { return bootstrapSession(true); });
        }
      });
    }
    bindClick('btn-connect', function () { return bootstrapSession(true); });
    const searchQuery = byId('search-query');
    if (searchQuery) {
      searchQuery.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter') { ev.preventDefault(); runSafe(runSearch); }
      });
    }
    bindClick('conn-status', function () {
      return apiFetch('GET', '/api/health').then(function (res) {
        const d = (res && res.data) || {};
        showAlert('服务状态：' + (d.status ? labelStatus(d.status) : '正常'), 'info');
      });
    });

    bindClick('btn-compare', runCompare);
    bindClick('btn-refresh-sessions', loadSessions);
    bindClick('btn-issue-ticket', issueTicket);
    bindClick('btn-copy-ticket', copyTicket);
    bindClick('btn-submit-annotation', submitAnnotation);
    bindClick('btn-wb-preview', previewWriteback);
    bindClick('btn-wb-apply', applyWriteback);
    ['wb-rel-path', 'wb-sheet-name', 'wb-cell-ref', 'wb-row', 'wb-col', 'wb-new-value', 'wb-force-formula', 'wb-clean-export-rel'].forEach(function (id) {
      bindInput(id, 'input', clearWritebackPreview);
      bindInput(id, 'change', clearWritebackPreview);
    });

    bindClick('btn-ob-scan', runOutboundScan);
    bindClick('btn-ob-preview', previewSanitize);
    bindClick('btn-ob-apply', applySanitize);
    ['ob-in-rel', 'ob-out-rel', 'ob-overwrite'].forEach(function (id) {
      bindInput(id, 'input', clearSanitizePreview);
      bindInput(id, 'change', clearSanitizePreview);
    });

    bindClick('btn-search', runSearch);
    bindClick('btn-tm-refresh', loadAnchors);
    bindClick('btn-tm-preview', function () { return previewTimemachine(false); });
    bindClick('btn-tm-authorize-preview', function () { return previewTimemachine(true); });
    bindClick('btn-tm-restore', applyTimemachine);
    ['tm-anchor-id', 'tm-dest-rel', 'tm-scope', 'tm-prefix', 'tm-paths'].forEach(function (id) {
      bindInput(id, 'input', clearTmPreview);
      bindInput(id, 'change', clearTmPreview);
    });

    bindClick('btn-st-scan', runStorageScan);
    bindClick('btn-st-dup', runStorageDup);
    bindClick('btn-q-stage-preview', previewQuarantineStage);
    bindClick('btn-q-stage-apply', applyQuarantineStage);
    bindClick('btn-q-refresh', loadQuarantineList);
    bindClick('btn-q-restore-preview', function () { return previewQuarantineRestore(false); });
    bindClick('btn-q-restore-authorize-preview', function () { return previewQuarantineRestore(true); });
    bindClick('btn-q-restore-apply', applyQuarantineRestore);
    bindClick('btn-q-purge-preview', previewQuarantinePurge);
    bindClick('btn-q-purge-apply', applyQuarantinePurge);
    bindInput('q-stage-paths', 'input', invalidateStagePreview);
    bindInput('q-stage-paths', 'change', invalidateStagePreview);
    const qList = byId('q-entries-list');
    if (qList) {
      qList.addEventListener('change', function () {
        state.qRestorePending = null;
        state.qPurgePending = null;
        showEl(byId('q-restore-preview-box'), false);
        showEl(byId('q-purge-preview-box'), false);
      });
    }

    window.addEventListener('hashchange', function () {
      const view = parseHash();
      switchView(view);
      if (state.connected && state.pendingSessionId) {
        const sid = state.pendingSessionId;
        state.pendingSessionId = '';
        loadSessionDetail(sid).catch(function () {});
      }
    });
  }

  function consumeBootstrapSignal() {
    const parts = String(document.cookie || '').split(';');
    for (let i = 0; i < parts.length; i += 1) {
      if (parts[i].trim() === 'ds_boot=1') {
        document.cookie = 'ds_boot=; Path=/; Max-Age=0; SameSite=Strict';
        return true;
      }
    }
    return false;
  }

  document.addEventListener('DOMContentLoaded', function () {
    bindEvents();
    const view = parseHash();
    switchView(view);
    if (consumeBootstrapSignal() || state.pendingSessionId || state.token) {
      runSafe(function () { return bootstrapSession(false); });
    }
  });
})();
