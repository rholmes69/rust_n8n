// n8r editor — dependency-free single-page app.
// All user/workflow data is rendered with textContent (never innerHTML) to avoid XSS.
'use strict';

// ------------------------------------------------------------------ helpers
const $app = document.getElementById('app');
const S = { me: null, nodeTypes: [], credTypes: [], creds: [] };

function h(tag, props, ...kids) {
  const el = tag === 'svg' || tag === 'path' || tag === 'text' || tag === 'g' || tag === 'rect'
    ? document.createElementNS('http://www.w3.org/2000/svg', tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
    else if (k === 'value' || k === 'checked') el[k] = v;
    else if (k === 'class') el.setAttribute('class', v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

function toast(msg, isErr) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = 'toast' + (isErr ? ' error' : '');
  clearTimeout(toast._t);
  toast._t = setTimeout(() => t.classList.add('hidden'), isErr ? 6000 : 2500);
}

async function api(method, path, body) {
  const opts = { method, headers: { 'x-n8r-csrf': '1' }, credentials: 'same-origin' };
  if (body !== undefined) { opts.headers['content-type'] = 'application/json'; opts.body = JSON.stringify(body); }
  const r = await fetch('/api' + path, opts);
  let data = null;
  try { data = await r.json(); } catch (_) { /* empty */ }
  if (r.status === 401 && !path.startsWith('/auth/login')) { S.me = null; location.hash = '#/login'; throw new Error('Please sign in'); }
  if (r.status === 403 && data && String(data.error).startsWith('mfa_enrollment_required')) {
    if (location.hash !== '#/settings') location.hash = '#/settings';
    throw new Error('Your organisation requires two-factor authentication. Set it up below to continue.');
  }
  if (!r.ok) throw new Error((data && data.error) || ('HTTP ' + r.status));
  return data;
}

const fmtTime = (s) => s ? new Date(s).toLocaleString() : '';
const pretty = (v) => JSON.stringify(v, null, 2);
const uid = () => (crypto.randomUUID ? crypto.randomUUID() : Math.random().toString(36).slice(2) + Date.now().toString(36));
const typeDesc = (t) => S.nodeTypes.find((d) => d.type === t) || { displayName: t, inputs: 1, outputs: ['main'], parameters: [], color: '#999' };
/** Output labels of a node — Switch's depend on its rules (mirrors nodes::node_outputs). */
function nodeOutputs(node) {
  const d = typeDesc(node.type);
  if (!d.dynamicOutputs) return d.outputs;
  const p = node.parameters || {};
  const rules = Array.isArray(p.rules) ? p.rules : [];
  const outs = rules.map((r, i) => (r.name || '').trim() || `rule ${i}`);
  const fb = p.fallback === undefined ? true : (p.fallback === true || p.fallback === 'true');
  if (fb || !outs.length) outs.push('fallback');
  return outs;
}
const nodeDesc = (node) => ({ ...typeDesc(node.type), outputs: nodeOutputs(node) });
const statusBadge = (s) => h('span', { class: 'badge ' + s }, s);

// ------------------------------------------------------------------ layout
function shell(active, ...content) {
  const link = (href, label, key) => h('a', { href, class: active === key ? 'active' : '' }, label);
  $app.replaceChildren(
    h('div', { class: 'topbar' },
      h('span', { class: 'brand' }, 'n8r'),
      h('nav', {},
        link('#/dashboard', 'Dashboard', 'dashboard'),
        link('#/workflows', 'Workflows', 'workflows'),
        link('#/executions', 'Executions', 'executions'),
        link('#/credentials', 'Credentials', 'credentials'),
        link('#/variables', 'Variables', 'variables'),
        link('#/settings', S.me && S.me.role === 'admin' ? 'Settings & Audit' : 'Settings', 'settings')),
      h('span', { class: 'spacer' }),
      h('span', { class: 'user' }, S.me ? `${S.me.email} (${S.me.role})` : ''),
      h('button', { class: 'small', onclick: logout }, 'Sign out')),
    ...content);
}

async function logout() {
  try { await api('POST', '/auth/logout'); } catch (_) { /* ignore */ }
  S.me = null; location.hash = '#/login';
}

// ------------------------------------------------------------------ auth pages
function authPage(mode, params) {
  const email = h('input', { type: 'email', autocomplete: 'username', placeholder: 'you@example.org' });
  const pw = h('input', { type: 'password', autocomplete: mode === 'setup' ? 'new-password' : 'current-password' });
  const err = h('div', { class: 'err' }, (params && params.get('error')) || '');
  const sso = S.setup && S.setup.sso;
  const box = h('form', { class: 'auth-box' });
  const mfaStep = (mfaToken) => {
    const code = h('input', { inputmode: 'numeric', autocomplete: 'one-time-code', placeholder: '123456 or a recovery code' });
    const e2 = h('div', { class: 'err' });
    box.onsubmit = async (ev) => {
      ev.preventDefault(); e2.textContent = '';
      try { const r = await api('POST', '/auth/mfa/verify', { mfaToken, code: code.value }); S.me = r.user; location.hash = '#/workflows'; }
      catch (ex) { e2.textContent = ex.message; if (/sign in again|expired/.test(ex.message)) setTimeout(() => authPage('login'), 1500); }
    };
    box.replaceChildren(h('h2', {}, 'Two-factor authentication'),
      h('div', { class: 'help' }, 'Enter the 6-digit code from your authenticator app, or one of your recovery codes.'),
      h('label', {}, 'Code'), code,
      h('div', { style: { marginTop: '16px' } }, h('button', { class: 'primary', type: 'submit', style: { width: '100%' } }, 'Verify')),
      h('div', { style: { marginTop: '8px' } }, h('button', { type: 'button', class: 'small', onclick: () => authPage('login') }, '← Back')), e2);
    code.focus();
  };
  box.onsubmit = async (e) => {
    e.preventDefault(); err.textContent = '';
    try {
      const r = await api('POST', mode === 'setup' ? '/setup' : '/auth/login', { email: email.value, password: pw.value });
      if (r.mfaRequired) return mfaStep(r.mfaToken);
      S.me = r.user; location.hash = '#/workflows';
    } catch (ex) { err.textContent = ex.message; }
  };
  box.append(
    h('h2', {}, mode === 'setup' ? 'Create the admin account' : 'Sign in to n8r'),
    h('div', { class: 'help' }, mode === 'setup'
      ? 'First run: this account will be the administrator. Use 12+ characters with 3 of: lowercase, uppercase, digit, symbol.'
      : 'Workflow automation'),
    sso && mode !== 'setup' ? h('div', { style: { marginTop: '16px' } },
      h('a', { class: 'btn sso-btn', href: '/api/auth/oidc/login' }, sso.label),
      h('div', { class: 'or' }, 'or with a local account')) : null,
    h('label', {}, 'Email'), email,
    h('label', {}, 'Password'), pw,
    h('div', { style: { marginTop: '16px' } }, h('button', { class: 'primary', type: 'submit', style: { width: '100%' } }, mode === 'setup' ? 'Create account' : 'Sign in')),
    err);
  $app.replaceChildren(h('div', { class: 'auth-wrap' }, box));
  email.focus();
}

// ------------------------------------------------------------------ workflows list
async function workflowsPage() {
  const list = await api('GET', '/workflows');
  const create = async () => {
    const wf = await api('POST', '/workflows', {
      name: 'My workflow',
      nodes: [{ id: uid(), name: 'Manual Trigger', type: 'manualTrigger', position: [120, 200], parameters: {} }],
      connections: [],
    });
    location.hash = '#/workflow/' + wf.id;
  };
  const toggle = async (w, cb) => {
    try { await api('POST', `/workflows/${w.id}/activate`, { active: cb.checked }); toast(cb.checked ? 'Activated' : 'Deactivated'); }
    catch (e) { cb.checked = !cb.checked; toast(e.message, true); }
  };
  const del = async (w) => {
    if (!confirm(`Delete workflow "${w.name}"?`)) return;
    await api('DELETE', '/workflows/' + w.id); route();
  };
  const fileIn = h('span', {});
  shell('workflows', h('div', { class: 'page' },
    h('h1', {}, 'Workflows', h('span', { class: 'spacer' }), fileIn,
      h('button', { onclick: templateGallery }, '🧩 From template'),
      h('button', { onclick: importDialog }, '⬆ Import (n8r / n8n)'),
      h('button', { class: 'primary', onclick: create }, '+ New workflow')),
    list.length === 0 ? h('div', { class: 'card empty' }, 'No workflows yet. Create one to get started.') :
      h('table', {},
        h('tr', {}, h('th', {}, 'Name'), h('th', {}, 'Nodes'), h('th', {}, 'Updated'), h('th', {}, 'Active'), h('th', {}, 'Your access')),
        list.map((w) => {
          const cb = h('input', { type: 'checkbox', checked: w.active });
          cb.addEventListener('click', (e) => e.stopPropagation());
          cb.addEventListener('change', () => toggle(w, cb));
          return h('tr', { class: 'click', onclick: () => { location.hash = '#/workflow/' + w.id; } },
            h('td', {}, h('b', {}, w.name), w.containsPhi ? h('span', { class: 'badge phi', style: { marginLeft: '6px' }, title: 'Tagged as containing PHI' }, '🛡 PHI') : null),
            h('td', {}, w.nodeCount), h('td', {}, fmtTime(w.updatedAt)),
            h('td', {}, w.myRole === 'viewer' ? (w.active ? 'on' : 'off') : cb),
            h('td', {}, h('span', { class: 'help' }, w.myRole), ' ',
              w.myRole === 'owner' ? h('button', { class: 'small danger', onclick: (e) => { e.stopPropagation(); del(w); } }, 'Delete') : null));
        }))));
}

// ------------------------------------------------------------------ import (n8r and n8n workflows)
function importDialog() {
  const close = () => overlay.remove();
  const paste = h('textarea', { rows: 8, spellcheck: 'false', placeholder: 'Or paste JSON here — a downloaded workflow, an `n8n export:workflow` file, or nodes copied in the n8n editor (Ctrl+C)' });
  const result = h('div', {});
  const run = async (text, label) => {
    let j;
    try { j = JSON.parse(text); } catch (e) { toast(`${label} isn't valid JSON`, true); return; }
    result.replaceChildren(h('div', { class: 'help' }, 'Importing…'));
    try {
      const r = await api('POST', '/workflows/import', j);
      result.replaceChildren(...r.imported.map((w) => h('div', { class: 'card import-result' },
        h('div', { class: 'row' }, h('b', {}, w.name), h('span', { class: 'badge', style: { marginLeft: '6px' } }, w.source === 'n8n' ? 'from n8n' : 'n8r'),
          w.unsupported.length ? h('span', { class: 'badge err', style: { marginLeft: '6px' } }, `${w.unsupported.length} to replace`) : h('span', { class: 'badge on', style: { marginLeft: '6px' } }, 'all nodes converted'),
          h('span', { class: 'spacer' }), h('button', { class: 'small primary', onclick: () => { close(); location.hash = '#/workflow/' + w.id; } }, 'Open')),
        w.unsupported.length ? h('div', {}, h('div', { class: 'help', style: { marginTop: '6px' } }, 'Placeholders (they stop the workflow until replaced):'),
          h('ul', { class: 'import-list' }, w.unsupported.map((u) => h('li', {}, u)))) : null,
        w.warnings.length ? h('details', { open: w.warnings.length <= 6 ? 'open' : null }, h('summary', { class: 'help' }, `${w.warnings.length} thing(s) to check`),
          h('ul', { class: 'import-list' }, w.warnings.map((u) => h('li', {}, u)))) : null)));
      toast(`Imported ${r.imported.length} workflow(s)`);
    } catch (e) { result.replaceChildren(h('div', { class: 'notice' }, e.message)); }
  };
  const file = h('input', { type: 'file', accept: '.json,application/json', onchange: async (e) => { const f = e.target.files[0]; if (f) run(await f.text(), f.name); } });
  const overlay = h('div', { class: 'modal-bg', onclick: (e) => { if (e.target === overlay) close(); } },
    h('div', { class: 'modal' },
      h('h2', { style: { marginTop: 0 } }, '⬆ Import workflows', h('span', { class: 'spacer' }), h('button', { class: 'small', onclick: close }, '✕')),
      h('div', { class: 'help', style: { marginBottom: '10px' } }, 'n8r exports, and n8n workflows: common n8n nodes are converted with their settings; anything without an n8r equivalent becomes a marked placeholder. Imported workflows start inactive. Credentials are matched by name — n8n exports never contain secrets.'),
      file, paste,
      h('div', { class: 'row', style: { marginTop: '8px' } }, h('button', { class: 'primary', onclick: () => run(paste.value, 'The pasted text') }, 'Import pasted JSON')),
      result));
  document.body.append(overlay);
}

async function templateGallery() {
  const list = await api('GET', '/templates');
  const close = () => overlay.remove();
  const overlay = h('div', { class: 'modal-bg', onclick: (e) => { if (e.target === overlay) close(); } },
    h('div', { class: 'modal' },
      h('h2', { style: { marginTop: 0 } }, '🧩 Start from a template', h('span', { class: 'spacer' }), h('button', { class: 'small', onclick: close }, '✕')),
      h('div', { class: 'help', style: { marginBottom: '12px' } }, 'Reviewed starting points. After creating, add your credentials and replace placeholder values (group IDs, table names, URLs).'),
      h('div', { class: 'tpl-grid' }, list.map((t) => h('div', { class: 'tpl' },
        h('b', {}, t.name), t.containsPhi ? h('span', { class: 'badge phi', style: { marginLeft: '6px' } }, '🛡 PHI') : null,
        h('div', { class: 'help', style: { margin: '6px 0' } }, t.description),
        h('div', { class: 'help' }, `${t.nodes} nodes · needs: ${t.credentials.length ? t.credentials.join(', ') : 'no credentials'}`),
        h('div', { style: { marginTop: '6px' } }, (t.tags || []).map((g) => h('span', { class: 'badge', style: { marginRight: '4px' } }, g))),
        h('button', { class: 'primary small', style: { marginTop: '10px' }, onclick: async () => {
          try { const wf = await api('POST', `/templates/${t.id}/use`); close(); location.hash = '#/workflow/' + wf.id; } catch (e) { toast(e.message, true); }
        } }, 'Use this template'))))));
  document.body.append(overlay);
}

// ------------------------------------------------------------------ editor
const NODE_W = 190;
const nodeH = (d) => Math.max(58, 24 * Math.max(d.inputs, d.outputs.length) + 14);
const portY = (i, n, H) => ((i + 1) * H) / (n + 1);
let E = null; // editor state

async function editorPage(id) {
  const [wf, creds, cpInfo, wfs] = await Promise.all([api('GET', '/workflows/' + id), api('GET', '/credentials'), api('GET', '/copilot/settings'), api('GET', '/workflows')]);
  S.creds = creds;
  S.workflows = wfs;
  const pins = await api('GET', `/workflows/${id}/pins`);
  S.copilotInfo = cpInfo;
  E = { wf, sel: null, dirty: false, run: null, pan: { x: 40, y: 20 }, zoom: 1, drag: null, outTab: 0, panel: (S.lastPanel || 'node'), pins };

  const nameInput = h('input', { class: 'name', value: wf.name, oninput: (e) => { E.wf.name = e.target.value; setDirty(); } });
  const dirtyEl = h('span', { class: 'dirty' });
  const active = h('input', { type: 'checkbox', checked: wf.active });
  active.addEventListener('change', async () => {
    try {
      if (E.dirty) await save();
      const r = await api('POST', `/workflows/${E.wf.id}/activate`, { active: active.checked });
      E.wf.active = r.active; toast(r.active ? 'Workflow active' : 'Workflow inactive');
    } catch (e) { active.checked = !active.checked; toast(e.message, true); }
  });
  const runBtn = h('button', { class: 'primary', onclick: execute }, '▶ Execute workflow');
  E.runBtn = runBtn;
  E.nameInput = nameInput;
  E.activeCb = active;
  E.readOnly = wf.myRole === 'viewer';
  if (E.readOnly) { active.disabled = true; runBtn.disabled = true; }
  E.dirtyEl = dirtyEl;

  const palette = h('div', { class: 'palette' },
    ['trigger', 'action'].map((g) => [
      h('h4', {}, g === 'trigger' ? 'Triggers' : 'Actions'),
      S.nodeTypes.filter((d) => d.group === g).map((d) => h('div', {
        class: 'pal-item', draggable: 'true', title: d.description,
        ondragstart: (e) => e.dataTransfer.setData('text/n8r-node', d.type),
        onclick: () => {
          const r = E.canvas.getBoundingClientRect();
          addNode(d.type, toWorld(r.left + r.width / 2 - 95, r.top + r.height / 2 - 30));
        },
      }, h('span', { class: 'dot', style: { background: d.color } }), d.displayName)),
    ]));

  E.edges = h('svg', { class: 'edges', width: '1', height: '1' });
  E.world = h('div', { class: 'world' }, E.edges);
  E.canvas = h('div', { class: 'canvas', tabindex: '0' }, E.world,
    h('div', { class: 'canvas-tools' },
      h('button', { class: 'small', onclick: () => zoomBy(1.2) }, '+'),
      h('button', { class: 'small', onclick: () => zoomBy(1 / 1.2) }, '−'),
      h('button', { class: 'small', onclick: fitView }, 'Fit')),
    h('div', { class: 'canvas-hint' }, 'Drag from ● to ● to connect · Drag background to pan · Wheel to zoom · Del removes selection'));
  E.side = h('div', { class: 'side' });

  shell('workflows',
    h('div', { class: 'edbar' },
      h('button', { class: 'small', onclick: () => { location.hash = '#/workflows'; } }, '←'),
      nameInput, dirtyEl,
      (wf.settings || {}).containsPhi ? h('span', { class: 'badge phi', title: 'Outbound calls only to PHI-approved hosts; the cloud Copilot never sees item values' }, '🛡 Contains PHI') : null,
      wf.myRole === 'viewer' ? h('span', { class: 'badge' }, '👁 View only') : null,
      h('span', { class: 'spacer' }),
      h('button', { class: 'small', onclick: () => { location.hash = '#/executions?workflowId=' + E.wf.id; } }, 'Executions'),
      h('button', { class: 'small', onclick: exportWf }, 'Export'),
      h('button', { class: 'small copilot-btn', title: 'AI Copilot (Ctrl+Space)', onclick: () => openCopilot() }, '✨ Copilot'),
      h('label', { class: 'switch' }, active, 'Active'),
      h('button', { onclick: () => save().then(() => toast('Saved')).catch((e) => toast(e.message, true)) }, 'Save'),
      runBtn),
    h('div', { class: 'editor' }, palette, E.canvas, E.side));

  bindCanvas();
  renderCanvas();
  renderSide();
  if (wf.nodes.length) fitView();
}

function exportWf() {
  const blob = new Blob([JSON.stringify(wfPayload(), null, 2)], { type: 'application/json' });
  const a = h('a', { href: URL.createObjectURL(blob), download: (E.wf.name || 'workflow').replace(/[^\w.-]+/g, '_') + '.json' });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

function setDirty() { E.dirty = true; E.dirtyEl.textContent = '● unsaved changes'; }
function wfPayload() { return { name: E.wf.name, nodes: E.wf.nodes, connections: E.wf.connections, settings: E.wf.settings || {} }; }

async function save() {
  if (E.readOnly) throw new Error('You have view-only access to this workflow');
  const r = await api('PUT', '/workflows/' + E.wf.id, wfPayload());
  E.wf.updatedAt = r.updatedAt; E.dirty = false; E.dirtyEl.textContent = '';
}

async function execute() {
  E.runBtn.disabled = true; E.runBtn.textContent = 'Running…';
  try {
    const r = await api('POST', `/workflows/${E.wf.id}/run`, { workflow: wfPayload() });
    E.run = {};
    for (const nr of r.nodeRuns) E.run[nr.nodeId] = nr;
    if (r.status === 'success') toast(`Execution succeeded (${r.nodeRuns.length} nodes)`);
    else toast('Execution failed: ' + r.error, true);
    renderCanvas(); renderSide();
  } catch (e) { toast(e.message, true); }
  finally { E.runBtn.disabled = false; E.runBtn.textContent = '▶ Execute workflow'; }
}

function uniqueName(base) {
  const names = new Set(E.wf.nodes.map((n) => n.name));
  if (!names.has(base)) return base;
  for (let i = 1; ; i++) if (!names.has(`${base} ${i}`)) return `${base} ${i}`;
}

function addNode(type, pos) {
  const d = typeDesc(type);
  const n = { id: uid(), name: uniqueName(d.displayName), type, position: [Math.round(pos.x), Math.round(pos.y)], parameters: {} };
  E.wf.nodes.push(n);
  E.sel = { kind: 'node', id: n.id };
  setDirty(); renderCanvas(); renderSide();
}

function removeSelection() {
  if (!E.sel) return;
  if (E.sel.kind === 'node') {
    E.wf.nodes = E.wf.nodes.filter((n) => n.id !== E.sel.id);
    E.wf.connections = E.wf.connections.filter((c) => c.source !== E.sel.id && c.target !== E.sel.id);
  } else {
    E.wf.connections.splice(E.sel.index, 1);
  }
  E.sel = null; setDirty(); renderCanvas(); renderSide();
}

function toWorld(sx, sy) {
  const r = E.canvas.getBoundingClientRect();
  return { x: (sx - r.left - E.pan.x) / E.zoom, y: (sy - r.top - E.pan.y) / E.zoom };
}
function applyTransform() { E.world.style.transform = `translate(${E.pan.x}px, ${E.pan.y}px) scale(${E.zoom})`; }
function zoomBy(f, cx, cy) {
  const r = E.canvas.getBoundingClientRect();
  cx = cx ?? r.left + r.width / 2; cy = cy ?? r.top + r.height / 2;
  const before = toWorld(cx, cy);
  E.zoom = Math.min(2, Math.max(0.3, E.zoom * f));
  E.pan.x = cx - r.left - before.x * E.zoom; E.pan.y = cy - r.top - before.y * E.zoom;
  applyTransform();
}
function fitView() {
  if (!E.wf.nodes.length) return;
  const xs = E.wf.nodes.map((n) => n.position[0]), ys = E.wf.nodes.map((n) => n.position[1]);
  const minX = Math.min(...xs), maxX = Math.max(...xs) + NODE_W, minY = Math.min(...ys), maxY = Math.max(...ys) + 80;
  const r = E.canvas.getBoundingClientRect();
  E.zoom = Math.min(1.2, Math.max(0.3, Math.min((r.width - 120) / (maxX - minX), (r.height - 120) / (maxY - minY))));
  E.pan.x = (r.width - (maxX - minX) * E.zoom) / 2 - minX * E.zoom;
  E.pan.y = (r.height - (maxY - minY) * E.zoom) / 2 - minY * E.zoom;
  applyTransform();
}

function portPos(node, kind, idx) {
  const d = nodeDesc(node); const H = nodeH(d);
  const n = kind === 'in' ? d.inputs : d.outputs.length;
  return { x: node.position[0] + (kind === 'in' ? 0 : NODE_W), y: node.position[1] + portY(idx, n, H) };
}
function curve(a, b) {
  const dx = Math.max(50, Math.abs(b.x - a.x) / 2);
  return `M${a.x},${a.y} C${a.x + dx},${a.y} ${b.x - dx},${b.y} ${b.x},${b.y}`;
}

function renderEdges() {
  const kids = [];
  E.wf.connections.forEach((c, i) => {
    const s = E.wf.nodes.find((n) => n.id === c.source), t = E.wf.nodes.find((n) => n.id === c.target);
    if (!s || !t) return;
    const sel = E.sel && E.sel.kind === 'edge' && E.sel.index === i;
    kids.push(h('path', {
      d: curve(portPos(s, 'out', c.sourceOutput), portPos(t, 'in', c.targetInput)), class: sel ? 'sel' : '',
      onmousedown: (e) => { e.stopPropagation(); E.sel = { kind: 'edge', index: i }; renderCanvas(); renderSide(); },
    }));
  });
  if (E.drag && E.drag.kind === 'connect' && E.drag.to) kids.push(h('path', { class: 'temp', d: curve(E.drag.from, E.drag.to) }));
  E.edges.replaceChildren(...kids);
}

function renderCanvas() {
  applyTransform();
  [...E.world.querySelectorAll('.node')].forEach((n) => n.remove());
  for (const node of E.wf.nodes) {
    const d = nodeDesc(node); const H = nodeH(d);
    const run = E.run && E.run[node.id];
    const cls = ['node'];
    if (E.sel && E.sel.kind === 'node' && E.sel.id === node.id) cls.push('sel');
    if (run) cls.push(run.error ? 'fail' : 'ok');
    if (node.disabled) cls.push('disabled');
    const el = h('div', { class: cls.join(' '), style: { left: node.position[0] + 'px', top: node.position[1] + 'px', height: H + 'px' } },
      h('div', { class: 'stripe', style: { background: d.color } }),
      h('div', { class: 'title', title: node.name }, node.name),
      h('div', { class: 'sub' }, d.displayName + (node.disabled ? ' (disabled)' : '')),
      run ? h('div', { class: 'count' }, run.error ? '✕ error' : '✓ ' + run.outputs.map((o) => o.length).join(' / ') + ' items') : null,
      E.pins[node.id] ? h('div', { class: 'pin-badge', title: 'Output pinned for test runs' }, '📌') : null,
      node.settings && node.settings.retryOnFail ? h('div', { class: 'retry-badge', title: 'Retries on failure' }, '↻') : null,
      node.settings && (node.settings.notes || '').startsWith('⚠') ? h('div', { class: 'warn-badge', title: node.settings.notes }, '⚠ replace') : null);
    for (let i = 0; i < d.inputs; i++) {
      el.append(h('div', { class: 'port in', 'data-node': node.id, 'data-idx': i, style: { top: portY(i, d.inputs, H) - 7 + 'px' }, title: d.inputs > 1 ? `Input ${i + 1}` : 'Input' }));
    }
    d.outputs.forEach((label, i) => {
      const y = portY(i, d.outputs.length, H);
      el.append(h('div', {
        class: 'port out', style: { top: y - 7 + 'px' }, title: label,
        onmousedown: (e) => {
          e.stopPropagation(); e.preventDefault();
          E.drag = { kind: 'connect', source: node.id, out: i, from: portPos(node, 'out', i), to: null };
        },
      }));
      if (d.outputs.length > 1) el.append(h('div', { class: 'port-label', style: { top: y - 7 + 'px' } }, label));
    });
    el.addEventListener('mousedown', (e) => {
      if (e.button !== 0) return;
      e.stopPropagation();
      const w = toWorld(e.clientX, e.clientY);
      E.drag = { kind: 'node', id: node.id, dx: w.x - node.position[0], dy: w.y - node.position[1], moved: false };
      if (!(E.sel && E.sel.kind === 'node' && E.sel.id === node.id)) { E.sel = { kind: 'node', id: node.id }; E.outTab = 0; renderSide(); }
      el.classList.add('sel');
      E.world.querySelectorAll('.node.sel').forEach((x) => { if (x !== el) x.classList.remove('sel'); });
    });
    E.world.append(el);
  }
  renderEdges();
}

function bindCanvas() {
  const c = E.canvas;
  c.addEventListener('mousedown', (e) => {
    if (e.button !== 0) return;
    E.drag = { kind: 'pan', sx: e.clientX, sy: e.clientY, px: E.pan.x, py: E.pan.y };
    if (E.sel) { E.sel = null; renderCanvas(); renderSide(); }
  });
  c.addEventListener('wheel', (e) => { e.preventDefault(); zoomBy(e.deltaY < 0 ? 1.1 : 1 / 1.1, e.clientX, e.clientY); }, { passive: false });
  c.addEventListener('dragover', (e) => e.preventDefault());
  c.addEventListener('drop', (e) => {
    e.preventDefault();
    const t = e.dataTransfer.getData('text/n8r-node');
    if (t) { const w = toWorld(e.clientX, e.clientY); addNode(t, { x: w.x - 95, y: w.y - 29 }); }
  });
  window.onmousemove = (e) => {
    if (!E || !E.drag) return;
    const d = E.drag;
    if (d.kind === 'pan') { E.pan.x = d.px + e.clientX - d.sx; E.pan.y = d.py + e.clientY - d.sy; applyTransform(); }
    else if (d.kind === 'node') {
      const n = E.wf.nodes.find((x) => x.id === d.id); const w = toWorld(e.clientX, e.clientY);
      n.position = [Math.round(w.x - d.dx), Math.round(w.y - d.dy)]; d.moved = true;
      const el = [...E.world.querySelectorAll('.node')][E.wf.nodes.indexOf(n)];
      if (el) { el.style.left = n.position[0] + 'px'; el.style.top = n.position[1] + 'px'; }
      renderEdges();
    } else if (d.kind === 'connect') { d.to = toWorld(e.clientX, e.clientY); renderEdges(); }
  };
  window.onmouseup = (e) => {
    if (!E || !E.drag) return;
    const d = E.drag; E.drag = null;
    if (d.kind === 'node' && d.moved) setDirty();
    if (d.kind === 'connect') {
      const t = e.target.closest && e.target.closest('.port.in');
      if (t) {
        const conn = { source: d.source, sourceOutput: d.out, target: t.dataset.node, targetInput: Number(t.dataset.idx) };
        const dup = E.wf.connections.some((c) => c.source === conn.source && c.sourceOutput === conn.sourceOutput && c.target === conn.target && c.targetInput === conn.targetInput);
        if (conn.source !== conn.target && !dup) { E.wf.connections.push(conn); setDirty(); }
      }
      renderEdges();
    }
  };
  window.onkeydown = (e) => {
    if (!E || !document.body.contains(E.canvas)) return;
    if (e.ctrlKey && e.code === 'Space') { e.preventDefault(); openCopilot(); return; }
    const tag = (document.activeElement && document.activeElement.tagName) || '';
    if (['INPUT', 'TEXTAREA', 'SELECT'].includes(tag)) return;
    if ((e.key === 'Delete' || e.key === 'Backspace') && E.sel) { e.preventDefault(); removeSelection(); }
    if ((e.ctrlKey || e.metaKey) && e.key === 'z' && !e.shiftKey && cpState().undo.length) { e.preventDefault(); cpUndo(); }
    if ((e.ctrlKey || e.metaKey) && e.key === 's') { e.preventDefault(); save().then(() => toast('Saved')).catch((x) => toast(x.message, true)); }
  };
}

// ---------------------------------------------------- PostgreSQL pickers (tables/columns from the credential)
const PG = { cache: {} };
function pgSchema(credId) {
  if (!credId) return Promise.resolve(null);
  if (!PG.cache[credId]) PG.cache[credId] = api('GET', `/credentials/${credId}/postgres/schema`).catch((e) => { delete PG.cache[credId]; return { error: e.message }; });
  return PG.cache[credId];
}
function pgParam(node, name) {
  const v = node.parameters[name];
  return v !== undefined ? v : ((nodeDesc(node).parameters || []).find((p) => p.name === name) || {}).default;
}
function pgTableOf(schema, node) {
  if (!schema || !schema.tables) return null;
  const sch = String(pgParam(node, 'schema') || 'public'), t = String(pgParam(node, 'table') || '');
  return schema.tables.find((x) => x.schema === sch && x.name === t) || schema.tables.find((x) => x.schema === sch && x.name.toLowerCase() === t.toLowerCase());
}
let pgListSeq = 0;
// fills a <datalist> with table or column names once the schema loads
function pgDatalist(node, what) {
  const id = 'pgl' + (++pgListSeq);
  const dl = h('datalist', { id });
  const status = h('div', { class: 'help' });
  pgSchema(pgParam(node, 'credentialId')).then((sc) => {
    if (!sc) { status.textContent = 'Choose a credential to list ' + what + '.'; return; }
    if (sc.error) { status.textContent = 'Could not load ' + what + ': ' + sc.error; return; }
    let names = [];
    if (what === 'tables') {
      const sch = String(pgParam(node, 'schema') || 'public');
      names = sc.tables.filter((t) => t.schema === sch).map((t) => t.name);
      if (!names.length) status.textContent = `No tables in schema "${sch}".`;
    } else {
      const t = pgTableOf(sc, node);
      names = t ? t.columns.map((c) => c.name + (c.primaryKey ? '' : '')) : [];
      if (t) status.textContent = 'Columns: ' + t.columns.map((c) => `${c.name} (${c.type}${c.primaryKey ? ', key' : ''})`).join(', ');
    }
    dl.replaceChildren(...names.map((n) => h('option', { value: n })));
  });
  return { id, dl, status };
}

// ---------------------------------------------------- side panel (node parameters + output)
function paramInput(node, p) {
  const cur = node.parameters[p.name] !== undefined ? node.parameters[p.name] : p.default;
  const set = (v) => {
    node.parameters[p.name] = v; setDirty();
    if (typeDesc(node.type).dynamicOutputs) {
      const n = nodeOutputs(node).length;
      E.wf.connections = E.wf.connections.filter((c) => c.source !== node.id || c.sourceOutput < n);
      renderCanvas();
    }
  };
  switch (p.kind) {
    case 'boolean':
      return h('label', { class: 'switch' }, h('input', { type: 'checkbox', checked: !!cur, onchange: (e) => set(e.target.checked) }), p.label);
    case 'options':
      return h('select', { onchange: (e) => { set(e.target.value); renderSide(); } },
        p.options.map((o) => h('option', { value: o, selected: o === cur ? 'selected' : null }, o)));
    case 'text':
      return h('textarea', { rows: 4, style: { fontFamily: 'inherit', fontSize: '13px' }, value: typeof cur === 'string' ? cur : '', oninput: (e) => set(e.target.value) });
    case 'json': case 'code':
      return h('textarea', { spellcheck: 'false', rows: p.kind === 'code' ? 12 : 5, value: typeof cur === 'string' ? cur : pretty(cur), oninput: (e) => set(e.target.value) });
    case 'workflow': {
      const others = (S.workflows || []).filter((w) => w.id !== E.wf.id);
      return h('div', {},
        h('select', { onchange: (e) => { set(e.target.value); renderSide(); } },
          h('option', { value: '' }, '— choose a workflow —'),
          others.map((w) => h('option', { value: w.id, selected: w.id === cur ? 'selected' : null }, w.name))),
        cur ? h('button', { class: 'small', style: { marginTop: '6px' }, onclick: () => { location.hash = '#/workflow/' + cur; } }, 'Open that workflow') : null);
    }
    case 'credential': {
      const opts = S.creds.filter((c) => (!p.credentialType || c.type === p.credentialType) && (!p.credentialTypes || p.credentialTypes.includes(c.type)));
      return h('select', { onchange: (e) => { set(e.target.value); renderSide(); } },
        h('option', { value: '' }, '— none —'),
        opts.map((c) => h('option', { value: c.id, selected: c.id === cur ? 'selected' : null }, `${c.name} (${c.type})`)));
    }
    case 'pgTable': {
      const l = pgDatalist(node, 'tables');
      return h('div', {}, h('input', { value: cur ?? '', list: l.id, placeholder: 'patients', oninput: (e) => set(e.target.value), onchange: () => renderSide() }), l.dl, l.status);
    }
    case 'pgColumns': {
      const l = pgDatalist(node, 'columns');
      return h('div', {}, h('input', { value: cur ?? '', list: l.id, placeholder: p.placeholder || '', oninput: (e) => set(e.target.value) }), l.dl, l.status);
    }
    case 'conditions': {
      const ops = ['=', '!=', '<', '<=', '>', '>=', 'LIKE', 'ILIKE', 'IN', 'NOT IN', 'IS NULL', 'IS NOT NULL'];
      const rows = Array.isArray(cur) ? cur.map((x) => ({ ...x })) : [];
      const l = pgDatalist(node, 'columns');
      const box = h('div', {});
      const draw = () => {
        box.replaceChildren(l.dl,
          ...rows.map((r, i) => h('div', { class: 'field-row cond-row' },
            h('input', { placeholder: 'column', list: l.id, value: r.column || '', oninput: (e) => { r.column = e.target.value; set(rows); } }),
            h('select', { onchange: (e) => { r.op = e.target.value; set(rows); draw(); } }, ops.map((o) => h('option', { value: o, selected: o === (r.op || '=') ? 'selected' : null }, o))),
            /NULL/.test(r.op || '') ? h('span', {}) : h('input', { placeholder: 'value or {{ expression }}', value: r.value ?? '', oninput: (e) => { r.value = e.target.value; set(rows); } }),
            h('button', { class: 'small', onclick: () => { rows.splice(i, 1); set(rows); draw(); } }, '✕'))),
          h('button', { class: 'small', onclick: () => { rows.push({ column: '', op: '=', value: '' }); set(rows); draw(); } }, '+ Add condition'));
      };
      draw();
      return box;
    }
    case 'agentTools': {
      const rows = Array.isArray(cur) ? cur.map((x) => ({ ...x })) : [];
      const others = (S.workflows || []).filter((w) => w.id !== E.wf.id);
      const box = h('div', {});
      const draw = () => {
        box.replaceChildren(
          ...rows.map((r, i) => h('div', { class: 'card tool-row' },
            h('div', { class: 'row' },
              h('select', { onchange: (e) => { r.workflowId = e.target.value; set(rows); } },
                h('option', { value: '' }, '— workflow —'),
                others.map((w) => h('option', { value: w.id, selected: w.id === r.workflowId ? 'selected' : null }, w.name))),
              h('button', { class: 'small', onclick: () => { rows.splice(i, 1); set(rows); draw(); } }, '✕')),
            h('input', { placeholder: 'tool name, e.g. find_ticket (default: workflow name)', value: r.name || '', oninput: (e) => { r.name = e.target.value; set(rows); } }),
            h('input', { placeholder: 'when to use it, e.g. "Looks up a help-desk ticket by number"', value: r.description || '', oninput: (e) => { r.description = e.target.value; set(rows); } }))),
          h('button', { class: 'small', onclick: () => { rows.push({ workflowId: '', name: '', description: '' }); set(rows); draw(); } }, '+ Add workflow tool'));
      };
      draw();
      return box;
    }
    case 'fields': {
      const rows = Array.isArray(cur) ? cur.map((x) => ({ ...x })) : [];
      const box = h('div', {});
      const l = p.columnHints ? pgDatalist(node, 'columns') : null;
      const draw = () => {
        box.replaceChildren(l ? l.dl : '',
          ...rows.map((r, i) => h('div', { class: 'field-row' },
            h('input', { placeholder: l ? 'column' : 'name', list: l ? l.id : null, value: r.name || '', oninput: (e) => { r.name = e.target.value; set(rows); } }),
            h('input', { placeholder: 'value or {{ expression }}', value: r.value ?? '', oninput: (e) => { r.value = e.target.value; set(rows); } }),
            h('button', { class: 'small', onclick: () => { rows.splice(i, 1); set(rows); draw(); } }, '✕'))),
          h('button', { class: 'small', onclick: () => { rows.push({ name: '', value: '' }); set(rows); draw(); } }, '+ Add'));
      };
      draw();
      return box;
    }
    default:
      return h('input', { value: cur ?? '', placeholder: p.placeholder || '', oninput: (e) => set(e.target.value), onchange: p.rerender ? () => renderSide() : null });
  }
}

function renderSide() {
  const tab = (key, label) => h('button', { class: 'small' + (E.panel === key ? ' on' : ''), onclick: () => { E.panel = key; S.lastPanel = key; renderSide(); } }, label);
  E.sideBody = h('div', {});
  E.side.replaceChildren(h('div', { class: 'tabs side-tabs' }, tab('node', E.sel && E.sel.kind === 'node' ? 'Node' : 'Workflow'), tab('copilot', '✨ Copilot'), tab('history', '🕘 History')), E.sideBody);
  if (E.panel === 'copilot') renderCopilot();
  else if (E.panel === 'history') renderHistory();
  else renderNodeSide();
}

/** Sharing editor for a workflow or credential. */
function sharingCard(kind, id) {
  const card = h('div', { class: 'card' }, h('b', {}, kind === 'workflow' ? 'Sharing' : 'Sharing'), h('div', { class: 'help' }, 'Loading…'));
  const roles = kind === 'workflow' ? ['owner', 'editor', 'viewer'] : ['owner', 'user'];
  const base = kind === 'workflow' ? `/workflows/${id}/shares` : `/credentials/${id}/shares`;
  Promise.all([api('GET', base), api('GET', '/users/directory')]).then(([info, users]) => {
    let shares = info.shares.map((x) => ({ ...x }));
    const canEdit = info.myRole === 'owner';
    const body = h('div', {});
    const draw = () => {
      body.replaceChildren(...[
        shares.length ? null : h('div', { class: 'help' }, kind === 'workflow' ? 'Not shared yet — everyone can edit it until an owner is set.' : 'Not shared yet — everyone can use it.'),
        ...shares.map((sh, i) => h('div', { class: 'row', style: { marginTop: '4px' } },
          h('span', { style: { flex: 1 } }, sh.email),
          canEdit ? h('select', { style: { width: '110px' }, onchange: (e) => { sh.role = e.target.value; } },
            roles.filter((r) => sh.userId !== '*' || r !== 'owner').map((r) => h('option', { value: r, selected: r === sh.role ? 'selected' : null }, r))) : h('span', { class: 'help' }, sh.role),
          canEdit ? h('button', { class: 'small', onclick: () => { shares.splice(i, 1); draw(); } }, '✕') : null))].filter(Boolean));
      if (canEdit) {
        const pick = h('select', {}, h('option', { value: '' }, '+ add person…'), h('option', { value: '*' }, 'Everyone'),
          users.filter((u) => !shares.some((x) => x.userId === u.id)).map((u) => h('option', { value: u.id }, u.email)));
        pick.onchange = () => {
          if (!pick.value) return;
          shares.push({ userId: pick.value, email: pick.value === '*' ? 'Everyone' : users.find((u) => u.id === pick.value).email, role: kind === 'workflow' ? 'viewer' : 'user' });
          draw();
        };
        body.append(h('div', { class: 'row', style: { marginTop: '8px' } }, pick,
          h('button', { class: 'small primary', onclick: async () => {
            try { await api('PUT', base, shares.map((x) => ({ userId: x.userId, role: x.role }))); toast('Sharing saved'); } catch (e) { toast(e.message, true); }
          } }, 'Save sharing')));
      }
    };
    draw();
    card.replaceChildren(h('b', {}, 'Sharing'), h('div', { class: 'help' }, `Your access: ${info.myRole}`), body);
  }).catch((e) => card.replaceChildren(h('b', {}, 'Sharing'), h('div', { class: 'help' }, e.message)));
  return card;
}

function nodeSettingsBox(node) {
  const st = node.settings || {};
  const upd = (k, v) => { node.settings = { ...(node.settings || {}), [k]: v }; setDirty(); renderCanvas(); };
  return h('details', { class: 'node-settings', open: st.retryOnFail || st.onError === 'continue' || st.notes ? true : null },
    h('summary', {}, 'Settings'),
    h('label', { class: 'switch', style: { marginTop: '8px' } }, h('input', { type: 'checkbox', checked: !!st.retryOnFail, onchange: (e) => upd('retryOnFail', e.target.checked) }), 'Retry on fail'),
    h('div', { class: 'grid2' },
      h('div', {}, h('label', {}, 'Max tries'), h('input', { type: 'number', min: 1, max: 10, value: st.maxTries || 3, onchange: (e) => upd('maxTries', Number(e.target.value)) })),
      h('div', {}, h('label', {}, 'Wait between tries (ms)'), h('input', { type: 'number', min: 0, max: 60000, value: st.waitBetweenTries || 1000, onchange: (e) => upd('waitBetweenTries', Number(e.target.value)) }))),
    h('label', {}, 'On error'),
    h('select', { onchange: (e) => upd('onError', e.target.value) },
      h('option', { value: 'stop', selected: st.onError !== 'continue' ? 'selected' : null }, 'Stop the workflow'),
      h('option', { value: 'continue', selected: st.onError === 'continue' ? 'selected' : null }, 'Continue (pass items on with an "error" field)')),
    h('label', {}, 'Notes'),
    h('textarea', { rows: 2, value: st.notes || '', style: { fontFamily: 'inherit' }, onchange: (e) => upd('notes', e.target.value) }));
}

function pinBox(node, run) {
  const pinned = E.pins[node.id];
  const save = async (items) => {
    try {
      await api('PUT', `/workflows/${E.wf.id}/pins/${encodeURIComponent(node.id)}`, { items });
      E.pins[node.id] = items; toast('Output pinned — test runs use it instead of running the node'); renderCanvas(); renderSide();
    } catch (e) { toast(e.message, true); }
  };
  const btns = [];
  if (run && !run.error && run.outputs[0] && run.outputs[0].length && !pinned) {
    btns.push(h('button', { class: 'small', title: 'Freeze this output so test runs reuse it', onclick: () => save(run.outputs[0]) }, '📌 Pin output'));
  }
  if (pinned) {
    const ta = h('textarea', { rows: 6, value: pretty(pinned) });
    btns.push(
      h('button', { class: 'small', onclick: async () => { await api('DELETE', `/workflows/${E.wf.id}/pins/${encodeURIComponent(node.id)}`); delete E.pins[node.id]; renderCanvas(); renderSide(); } }, 'Unpin'),
      h('details', {}, h('summary', { class: 'help' }, 'Edit pinned data'), ta,
        h('button', { class: 'small', onclick: () => { try { const v = JSON.parse(ta.value); save(Array.isArray(v) ? v : [v]); } catch (e) { toast('Invalid JSON: ' + e.message, true); } } }, 'Save pinned data')));
  } else if (!run) {
    btns.push(h('button', { class: 'small', onclick: () => save([{}]) }, '📌 Pin sample data'));
  }
  return h('div', { class: 'row', style: { flexWrap: 'wrap', marginBottom: '6px' } }, btns);
}

function renderNodeSide() {
  const side = E.sideBody;
  if (!E.sel || E.sel.kind !== 'node') {
    const runs = E.run ? Object.values(E.run) : [];
    side.replaceChildren(...[
      h('h3', {}, 'Workflow'),
      h('div', { class: 'desc' }, 'Click a node to edit it. Drag nodes in from the left panel.'),
      h('div', { class: 'card' },
        h('label', { class: 'switch', style: { margin: 0 } },
          h('input', { type: 'checkbox', checked: !!(E.wf.settings || {}).containsPhi, onchange: (e) => { E.wf.settings = { ...(E.wf.settings || {}), containsPhi: e.target.checked }; setDirty(); renderSide(); } }),
          h('b', {}, '🛡 Contains PHI')),
        h('div', { class: 'help' }, 'Tagged workflows may only call hosts approved for PHI (Settings → Outbound network), and the cloud Copilot never sees their item values.'),
        !(E.wf.settings || {}).containsPhi ? h('label', { class: 'switch', style: { marginTop: '8px' }, title: S.me && S.me.role === 'admin' ? '' : 'Only an admin can change this' },
          h('input', { type: 'checkbox', disabled: !(S.me && S.me.role === 'admin'), checked: !!(E.wf.settings || {}).verifiedNoPhi,
            onchange: (e) => { E.wf.settings = { ...(E.wf.settings || {}), verifiedNoPhi: e.target.checked }; setDirty(); } }),
          '✅ Verified: no PHI (admin)') : null,
        !(E.wf.settings || {}).containsPhi ? h('div', { class: 'help' }, 'When "treat every workflow as PHI" is on, cloud AI (Copilot and AI node) only works on workflows an admin has verified here. Otherwise PHI rules apply: local model, or blocked.') : null),
      sharingCard('workflow', E.wf.id),
      h('div', { class: 'card' },
        h('b', {}, 'Error workflow'),
        h('div', { class: 'help' }, 'Runs when this workflow fails on a webhook or schedule (not on test runs). It must start with an Error Trigger.'),
        h('select', { style: { marginTop: '6px' }, onchange: (e) => { E.wf.settings = { ...(E.wf.settings || {}), errorWorkflow: e.target.value }; setDirty(); } },
          h('option', { value: '' }, '— none —'),
          (S.workflows || []).filter((w) => w.id !== E.wf.id).map((w) => h('option', { value: w.id, selected: (E.wf.settings || {}).errorWorkflow === w.id ? 'selected' : null }, w.name)))),
      E.sel && E.sel.kind === 'edge' ? h('div', { class: 'card' }, 'Connection selected. ', h('button', { class: 'small danger', onclick: removeSelection }, 'Delete connection')) : null,
      h('div', { class: 'card' },
        h('b', {}, 'Expressions'),
        h('div', { class: 'help' }, 'Any text parameter can use {{ }} expressions:'),
        h('pre', { class: 'json' }, '{{ $json.field }}\n{{ $json["key with spaces"] }}\n{{ $node["HTTP Request"].json.id }}\n{{ $json.price * 1.1 }}\n{{ "Hi " + $json.name }}\n{{ $now }}  {{ $today }}  {{ $itemIndex }}')),
      runs.length ? h('div', { class: 'card' }, h('b', {}, 'Last run'), runs.map((r) => h('div', { class: 'help' }, `${r.nodeName}: ${r.error ? 'error' : r.outputs.map((o) => o.length).join('/') + ' items'} · ${r.durationMs} ms`))) : null].filter(Boolean));
    return;
  }
  const node = E.wf.nodes.find((n) => n.id === E.sel.id);
  if (!node) return;
  const d = nodeDesc(node);
  const nameInput = h('input', { value: node.name });
  nameInput.addEventListener('change', () => {
    const v = nameInput.value.trim();
    if (!v || E.wf.nodes.some((n) => n !== node && n.name === v)) { toast('Node names must be unique and non-empty', true); nameInput.value = node.name; return; }
    node.name = v; setDirty(); renderCanvas();
  });
  const parts = [
    h('h3', {}, d.displayName), h('div', { class: 'desc' }, d.description),
    h('label', {}, 'Node name'), nameInput,
    h('label', { class: 'switch', style: { marginTop: '8px' } }, h('input', { type: 'checkbox', checked: !!node.disabled, onchange: (e) => { node.disabled = e.target.checked; setDirty(); renderCanvas(); } }), 'Disabled (pass items through)'),
  ];
  if (node.type === 'webhook') {
    const path = (node.parameters.path || '').replace(/^\/+|\/+$/g, '');
    parts.push(h('label', {}, 'Webhook URL (when workflow is active)'), h('div', { class: 'webhook-url' }, `${location.origin}/webhook/${path || '<path>'}`));
  }
  for (const p of d.parameters) {
    if (p.showFor && !Object.entries(p.showFor).every(([k, vals]) => vals.includes(String(pgParam(node, k))))) continue;
    if (p.kind === 'boolean') parts.push(h('div', { style: { marginTop: '10px' } }, paramInput(node, p)));
    else parts.push(h('label', {}, p.label), paramInput(node, p));
    if (p.help) parts.push(h('div', { class: 'help' }, p.help));
  }
  parts.push(nodeSettingsBox(node));
  const run = E.run && E.run[node.id];
  const pinned = E.pins[node.id];
  parts.push(h('h3', { style: { marginTop: '22px' } }, 'Output', pinned ? h('span', { class: 'badge', style: { marginLeft: '8px' } }, '📌 pinned') : null));
  parts.push(pinBox(node, run));
  if (run && run.notice) parts.push(h('div', { class: 'notice' }, run.notice));
  if (!run) parts.push(h('div', { class: 'help' }, 'Execute the workflow to see this node\'s output.'));
  else if (run.error) parts.push(h('pre', { class: 'json', style: { background: '#450a0a' } }, run.error));
  else {
    if (run.outputs.length > 1) {
      parts.push(h('div', { class: 'tabs' }, run.outputs.map((o, i) => h('button', {
        class: 'small' + (E.outTab === i ? ' on' : ''), onclick: () => { E.outTab = i; renderSide(); },
      }, `${d.outputs[i] || 'out ' + i} (${o.length})`))));
    }
    const out = run.outputs[Math.min(E.outTab, run.outputs.length - 1)] || [];
    parts.push(h('div', { class: 'help' }, `${out.length} item(s) · ${run.durationMs} ms`), h('pre', { class: 'json' }, pretty(out)));
  }
  parts.push(h('div', { style: { marginTop: '16px' } }, h('button', { class: 'danger', onclick: removeSelection }, 'Delete node')));
  side.replaceChildren(...parts);
}

// ------------------------------------------------------------------ version history
/** What changed from version `a` to version `b` (each {name, nodes, connections, settings}). */
function diffWorkflows(a, b) {
  const out = [];
  if (a.name !== b.name) out.push({ kind: 'mod', text: `Renamed "${a.name}" → "${b.name}"` });
  const an = new Map(a.nodes.map((n) => [n.id, n])), bn = new Map(b.nodes.map((n) => [n.id, n]));
  const nameOf = (id) => (bn.get(id) || an.get(id) || { name: '?' }).name;
  for (const [id, n] of bn) if (!an.has(id)) out.push({ kind: 'add', text: `Added node "${n.name}" (${typeDesc(n.type).displayName})` });
  for (const [id, n] of an) if (!bn.has(id)) out.push({ kind: 'del', text: `Removed node "${n.name}"` });
  for (const [id, nb] of bn) {
    const na = an.get(id); if (!na) continue;
    if (na.name !== nb.name) out.push({ kind: 'mod', text: `Renamed node "${na.name}" → "${nb.name}"` });
    if (!!na.disabled !== !!nb.disabled) out.push({ kind: 'mod', text: `"${nb.name}" ${nb.disabled ? 'disabled' : 'enabled'}` });
    const keys = new Set([...Object.keys(na.parameters || {}), ...Object.keys(nb.parameters || {})]);
    for (const k of keys) {
      const x = JSON.stringify((na.parameters || {})[k]), y = JSON.stringify((nb.parameters || {})[k]);
      if (x !== y) out.push({ kind: 'mod', text: `"${nb.name}" · ${k}`, before: x, after: y });
    }
    if (JSON.stringify(na.settings || {}) !== JSON.stringify(nb.settings || {})) out.push({ kind: 'mod', text: `"${nb.name}" · settings`, before: JSON.stringify(na.settings || {}), after: JSON.stringify(nb.settings || {}) });
    if (JSON.stringify(na.position) !== JSON.stringify(nb.position)) out.push({ kind: 'move', text: `Moved "${nb.name}"` });
  }
  const ck = (c) => `${c.source}|${c.sourceOutput}|${c.target}|${c.targetInput}`;
  const ac = new Set(a.connections.map(ck)), bc = new Set(b.connections.map(ck));
  for (const c of b.connections) if (!ac.has(ck(c))) out.push({ kind: 'add', text: `Connected "${nameOf(c.source)}" → "${nameOf(c.target)}"` });
  for (const c of a.connections) if (!bc.has(ck(c))) out.push({ kind: 'del', text: `Disconnected "${nameOf(c.source)}" → "${nameOf(c.target)}"` });
  if (JSON.stringify(a.settings || {}) !== JSON.stringify(b.settings || {})) out.push({ kind: 'mod', text: 'Workflow settings changed' });
  return out;
}

function diffView(changes) {
  if (!changes.length) return h('div', { class: 'help' }, 'No differences.');
  const moves = changes.filter((c) => c.kind === 'move').length;
  return h('div', { class: 'diff' },
    changes.filter((c) => c.kind !== 'move').map((c) => h('div', { class: 'diff-' + c.kind },
      { add: '+ ', del: '− ', mod: '~ ' }[c.kind] + c.text,
      c.before !== undefined ? h('div', { class: 'diff-vals' }, h('div', { class: 'diff-before' }, c.before ?? '(unset)'), h('div', { class: 'diff-after' }, c.after ?? '(unset)')) : null)),
    moves ? h('div', { class: 'help' }, `${moves} node(s) moved on the canvas`) : null);
}

async function renderHistory() {
  const body = E.sideBody;
  body.replaceChildren(h('div', { class: 'help' }, 'Loading history…'));
  let list;
  try { list = await api('GET', `/workflows/${E.wf.id}/versions`); } catch (e) { body.replaceChildren(h('div', { class: 'cp-error' }, e.message)); return; }
  const detail = h('div', {});
  const show = async (v) => {
    const ver = await api('GET', `/workflows/${E.wf.id}/versions/${v.version}`);
    const prev = list.find((x) => x.version < v.version);
    const prevVer = prev ? await api('GET', `/workflows/${E.wf.id}/versions/${prev.version}`) : null;
    detail.replaceChildren(h('div', { class: 'card' },
      h('b', {}, `Version ${v.version}`), h('div', { class: 'help' }, `${v.author} · ${fmtTime(v.createdAt)}${v.note ? ' · ' + v.note : ''}`),
      h('h4', {}, prevVer ? `Changes from v${prevVer.version}` : 'First version'),
      prevVer ? diffView(diffWorkflows(prevVer, ver)) : h('div', { class: 'help' }, `${ver.nodes.length} nodes`),
      h('h4', {}, 'Compared with the editor now'),
      diffView(diffWorkflows(ver, wfPayload())),
      h('div', { class: 'row', style: { marginTop: '10px' } },
        h('button', { class: 'primary', onclick: async () => {
          if (!confirm(`Restore version ${v.version}?${E.dirty ? ' Your unsaved changes will be lost.' : ''} (This creates a new version; nothing is deleted.)`)) return;
          try {
            await api('POST', `/workflows/${E.wf.id}/versions/${v.version}/restore`);
            E.dirty = false; toast(`Restored version ${v.version}`); route();
          } catch (e) { toast(e.message, true); }
        } }, 'Restore this version'))));
  };
  body.replaceChildren(
    h('div', { class: 'help', style: { marginBottom: '8px' } }, 'Every save that changes the workflow creates a version. Click one to see what changed.'),
    h('div', { class: 'versions' }, list.map((v, i) => h('div', { class: 'version', onclick: (e) => { body.querySelectorAll('.version').forEach((x) => x.classList.remove('on')); e.currentTarget.classList.add('on'); show(v); } },
      h('b', {}, `v${v.version}`), i === 0 ? h('span', { class: 'badge on', style: { marginLeft: '6px' } }, 'latest') : null,
      h('div', { class: 'help' }, `${v.author} · ${fmtTime(v.createdAt)}`),
      v.note ? h('div', { class: 'help' }, v.note) : null))),
    detail);
}

// ------------------------------------------------------------------ dashboard
const STATUS = { good: '#0aac23', critical: '#dc3c3d' };

function statTile(label, value, sub) {
  return h('div', { class: 'stat' }, h('div', { class: 'stat-label' }, label), h('div', { class: 'stat-value' }, value), sub ? h('div', { class: 'help' }, sub) : null);
}

/** Stacked success/error bars per time bucket, with a hover tooltip. */
function runsChart(buckets) {
  const W = 900, H = 220, P = { l: 36, r: 8, t: 10, b: 26 };
  const max = Math.max(1, ...buckets.map((b) => b.success + b.error));
  const step = Math.pow(10, Math.floor(Math.log10(max))); const top = Math.ceil(max / step) * step;
  const iw = W - P.l - P.r, ih = H - P.t - P.b, bw = iw / buckets.length, barW = Math.max(2, Math.min(28, bw - 4));
  const y = (v) => P.t + ih - (v / top) * ih;
  const svg = h('svg', { viewBox: `0 0 ${W} ${H}`, class: 'chart', role: 'img', 'aria-label': 'Executions over time, successes and failures' });
  for (const t of [0, top / 2, top]) {
    svg.append(h('path', { d: `M${P.l},${y(t)}H${W - P.r}`, stroke: t === 0 ? '#c2c2c2' : '#e7e7e7', 'stroke-width': 1 }));
    svg.append(h('text', { x: P.l - 6, y: y(t) + 4, 'text-anchor': 'end', class: 'axis' }, String(Math.round(t))));
  }
  const tip = h('div', { class: 'chart-tip hidden' });
  const bar = (x, y0, y1, color, round) => {
    const hgt = Math.max(0, y0 - y1); if (hgt <= 0) return null;
    const r = round ? Math.min(4, hgt, barW / 2) : 0;
    return h('path', { fill: color, d: `M${x},${y0}V${y1 + r}${r ? `Q${x},${y1} ${x + r},${y1}` : ''}H${x + barW - r}${r ? `Q${x + barW},${y1} ${x + barW},${y1 + r}` : ''}V${y0}Z` });
  };
  buckets.forEach((b, i) => {
    const x = P.l + i * bw + (bw - barW) / 2;
    const g = h('g', {});
    const ys = y(b.success), ye = y(b.success + b.error);
    const okBar = bar(x, y(0), ys, STATUS.good, b.error === 0);
    if (okBar) g.append(okBar);
    const errBar = bar(x, b.success ? ys - 2 : y(0), ye - (b.success ? 2 : 0), STATUS.critical, true);
    if (errBar && b.error) g.append(errBar);
    g.append(h('rect', { x: P.l + i * bw, y: P.t, width: bw, height: ih, fill: 'transparent',
      onmousemove: (e) => { tip.replaceChildren(h('b', {}, b.label), h('div', {}, `✓ ${b.success} succeeded`), h('div', {}, `✕ ${b.error} failed`)); tip.classList.remove('hidden'); tip.style.left = (e.offsetX + 12) + 'px'; tip.style.top = (e.offsetY - 10) + 'px'; },
      onmouseleave: () => tip.classList.add('hidden') }));
    svg.append(g);
    const every = Math.ceil(buckets.length / 8);
    if (i % every === 0) svg.append(h('text', { x: P.l + i * bw + bw / 2, y: H - 8, 'text-anchor': 'middle', class: 'axis' }, b.tick));
  });
  return h('div', { class: 'chart-wrap' },
    h('div', { class: 'legend' }, h('span', {}, h('i', { style: { background: STATUS.good } }), '✓ Succeeded'), h('span', {}, h('i', { style: { background: STATUS.critical } }), '✕ Failed')),
    svg, tip);
}

async function dashboardPage(params) {
  const hours = Number(params.get('hours') || 24);
  const d = await api('GET', '/stats?hours=' + hours);
  // bucket: hourly for ≤ 48 h, daily beyond
  const daily = hours > 48;
  const now = new Date(); const buckets = []; const index = {};
  const n = daily ? Math.ceil(hours / 24) : hours;
  for (let i = n - 1; i >= 0; i--) {
    const t = new Date(now); if (daily) { t.setHours(0, 0, 0, 0); t.setDate(t.getDate() - i); } else { t.setMinutes(0, 0, 0); t.setHours(t.getHours() - i); }
    const key = daily ? t.toDateString() : t.toISOString().slice(0, 13);
    const b = { success: 0, error: 0, tick: daily ? t.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) : t.toLocaleTimeString(undefined, { hour: 'numeric' }),
      label: daily ? t.toLocaleDateString() : t.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric' }) };
    buckets.push(b); index[key] = b;
  }
  for (const r of d.byHour) {
    const t = new Date(r.hour); const key = daily ? new Date(t.getFullYear(), t.getMonth(), t.getDate()).toDateString() : t.toISOString().slice(0, 13);
    const b = index[key]; if (b) { b.success += r.success; b.error += r.error; }
  }
  const T = d.totals;
  const range = (hh, label) => h('button', { class: 'small' + (hh === hours ? ' on' : ''), onclick: () => { location.hash = '#/dashboard?hours=' + hh; } }, label);
  shell('dashboard', h('div', { class: 'page' },
    h('h1', {}, 'Dashboard', h('span', { class: 'spacer' }), h('div', { class: 'tabs' }, range(24, 'Last 24 h'), range(168, '7 days'), range(720, '30 days')),
      h('button', { class: 'small', onclick: route }, 'Refresh')),
    h('div', { class: 'stats' },
      statTile('Executions', String(T.total), `${d.workflows.active} active of ${d.workflows.total} workflows`),
      statTile('Failure rate', (T.failureRate * 100).toFixed(1) + '%', `✕ ${T.error} failed · ✓ ${T.success} succeeded`),
      statTile('Average duration', T.avgMs == null ? '—' : (T.avgMs < 1000 ? T.avgMs + ' ms' : (T.avgMs / 1000).toFixed(1) + ' s')),
      statTile('Running now', String(T.running), 'By trigger: ' + (d.byMode.map((m) => `${m.mode} ${m.count}`).join(' · ') || '—')),
      statTile('Queue', `${(d.queue || {}).queued || 0} queued · ${(d.queue || {}).waiting || 0} waiting`,
        (d.queue || {}).nextResume ? 'next resume ' + fmtTime(d.queue.nextResume) : `${((d.queue || {}).workers || []).length} worker process(es) online`)),
    h('div', { class: 'card' }, h('h3', { style: { marginTop: 0 } }, daily ? 'Executions per day' : 'Executions per hour'), runsChart(buckets)),
    h('div', { class: 'grid2' },
      h('div', { class: 'card' }, h('h3', { style: { marginTop: 0 } }, 'Failing workflows'),
        d.topFailing.length ? h('table', {}, h('tr', {}, h('th', {}, 'Workflow'), h('th', {}, 'Failures'), h('th', {}, 'Last error')),
          d.topFailing.map((f) => h('tr', { class: 'click', onclick: () => { location.hash = '#/executions?workflowId=' + f.workflowId; } },
            h('td', {}, f.workflowName), h('td', {}, String(f.errors)), h('td', {}, (f.lastError || '').slice(0, 80))))) : h('div', { class: 'help' }, 'No failures in this period. ✓')),
      h('div', { class: 'card' }, h('h3', { style: { marginTop: 0 } }, 'Slowest nodes (average)'),
        d.slowestNodes.length ? h('table', {}, h('tr', {}, h('th', {}, 'Node'), h('th', {}, 'Workflow'), h('th', {}, 'Avg'), h('th', {}, 'Max'), h('th', {}, 'Runs')),
          d.slowestNodes.map((s) => h('tr', { class: 'click', onclick: () => { location.hash = '#/workflow/' + s.workflowId; } },
            h('td', {}, s.node, s.failures ? h('span', { class: 'badge error', style: { marginLeft: '6px' } }, `✕ ${s.failures}`) : null), h('td', {}, s.workflowName),
            h('td', {}, s.avgMs + ' ms'), h('td', {}, s.maxMs + ' ms'), h('td', {}, String(s.runs))))) : h('div', { class: 'help' }, 'No runs yet.'))),
    (d.queue && d.queue.workers && d.queue.workers.length) ? h('div', { class: 'card' }, h('h3', { style: { marginTop: 0 } }, 'Workers'),
      h('table', {}, h('tr', {}, h('th', {}, 'Worker'), h('th', {}, 'Mode'), h('th', {}, 'Host / PID'), h('th', {}, 'Running'), h('th', {}, 'Last seen')),
        d.queue.workers.map((w) => h('tr', {}, h('td', {}, w.id), h('td', {}, w.mode), h('td', {}, `${w.host} / ${w.pid}`), h('td', {}, String(w.running)), h('td', {}, fmtTime(w.lastSeen)))))) : null,
    h('div', { class: 'card' }, h('h3', { style: { marginTop: 0 } }, 'Next scheduled runs'),
      d.upcoming.length ? h('table', {}, h('tr', {}, h('th', {}, 'When'), h('th', {}, 'Workflow'), h('th', {}, 'Trigger'), h('th', {}, 'Cron')),
        d.upcoming.map((u) => h('tr', { class: 'click', onclick: () => { location.hash = '#/workflow/' + u.workflowId; } },
          h('td', {}, fmtTime(u.next)), h('td', {}, u.workflowName), h('td', {}, u.node), h('td', {}, h('code', {}, u.cron))))) : h('div', { class: 'help' }, 'No active schedules.'))));
}

// ------------------------------------------------------------------ AI Copilot (chat that edits the workflow)
const CP_EXAMPLES = [
  'Build a workflow: when a POST arrives at /intake, if body.priority is "high" send it to https://example.org/alerts, otherwise pass it through',
  'Every weekday at 7:00, call https://api.example.org/status and stop if status isn\'t "ok"',
  'Add a node after the selected node that adds a field receivedAt with the current time',
  'Explain what this workflow does',
  'Why did the last run fail?',
];

function cpState() {
  S.cp = S.cp || {};
  const id = E ? E.wf.id : '_';
  if (!S.cp[id]) S.cp[id] = { log: [], history: [], spent: 0, busy: false, abort: null, undo: [], allowRun: false, speak: false, input: '', status: '' };
  return S.cp[id];
}

function openCopilot() {
  E.panel = 'copilot'; S.lastPanel = 'copilot';
  renderSide();
  if (E.cpInput) E.cpInput.focus();
}

function cpLineEl(l) {
  const prefix = { user: '🗣 ', ai: '✨ ', error: '⚠ ', warn: '△ ', tool: '' }[l.who] || '';
  return h('div', { class: 'cp-line cp-' + l.who }, prefix + l.text);
}

function cpLine(who, text) {
  const cp = cpState();
  const l = { who, text };
  cp.log.push(l);
  if (E.panel === 'copilot' && E.cpLog && document.body.contains(E.cpLog)) {
    const ex = E.cpLog.querySelector('.cp-examples');
    if (ex) ex.remove();
    E.cpLog.append(cpLineEl(l));
    E.cpLog.scrollTop = E.cpLog.scrollHeight;
  }
}

function cpSetStatus(text) {
  const cp = cpState();
  cp.status = text;
  if (E.cpStatus && document.body.contains(E.cpStatus)) {
    E.cpStatus.replaceChildren(...(cp.busy ? [h('span', { class: 'spinner' }), h('span', {}, text || 'Working…'),
      h('button', { class: 'small', onclick: () => cp.abort && cp.abort.abort() }, 'Stop')] : []));
    E.cpStatus.classList.toggle('hidden', !cp.busy);
  }
}

function cpSpeak(text) {
  if (!cpState().speak || !window.speechSynthesis) return;
  speechSynthesis.cancel();
  speechSynthesis.speak(new SpeechSynthesisUtterance(text.slice(0, 400)));
}

function cpApply(w) {
  E.wf.name = w.name; E.wf.nodes = w.nodes; E.wf.connections = w.connections; if (w.settings) E.wf.settings = w.settings;
  if (E.nameInput) E.nameInput.value = w.name;
  if (E.sel && (E.sel.kind === 'edge' || !E.wf.nodes.some((n) => n.id === E.sel.id))) E.sel = null;
  setDirty(); renderCanvas();
}

function cpUndo() {
  const cp = cpState();
  const snap = cp.undo.pop();
  if (!snap) { cpLine('warn', 'Nothing of the Copilot\'s to undo.'); return; }
  cpApply(JSON.parse(snap));
  cpLine('tool', '↩ undid the Copilot\'s last change');
  if (E.panel === 'copilot') renderSide();
}

/** Instant commands that need no model. */
function cpQuick(text) {
  const words = text.toLowerCase().replace(/[^a-z0-9: ]+/g, ' ').split(/\s+/)
    .filter((w) => w && !['please', 'copilot', 'hey', 'ok', 'okay', 'now', 'the'].includes(w));
  while (words.length > 1 && ['it', 'that', 'this', 'workflow'].includes(words[words.length - 1])) words.pop();
  const s = words.join(' ');
  const map = {
    run: execute, execute, 'execute workflow': execute, test: execute, 'run workflow': execute,
    save: () => save().then(() => toast('Saved')), 'save workflow': () => save().then(() => toast('Saved')),
    undo: cpUndo, fit: fitView, 'zoom to fit': fitView,
    activate: () => { if (!E.activeCb.checked) E.activeCb.click(); },
    deactivate: () => { if (E.activeCb.checked) E.activeCb.click(); },
    clear: () => cpClear(), 'clear chat': () => cpClear(), 'new chat': () => cpClear(),
  };
  return map[s] || null;
}

function cpClear() {
  const cp = cpState();
  cp.log = []; cp.history = []; cp.spent = 0;
  renderSide();
}

async function cpSend(raw) {
  const cp = cpState();
  const text = (raw || '').trim();
  if (!text || cp.busy) return;
  cp.input = '';
  if (E.cpInput) E.cpInput.value = '';
  cpLine('user', text);
  const quick = cpQuick(text);
  if (quick) { try { await quick(); } catch (e) { cpLine('error', e.message); } return; }
  if (!S.copilotInfo || !S.copilotInfo.enabled) { cpLine('error', 'The Copilot is turned off. An admin can turn it on in Settings → AI Copilot.'); return; }

  cp.undo.push(JSON.stringify(wfPayload()));
  let changed = false;
  cp.busy = true; cp.abort = new AbortController();
  cpSetStatus('Thinking…');
  const sel = E.sel && E.sel.kind === 'node' ? (E.wf.nodes.find((n) => n.id === E.sel.id) || {}).name : null;
  const handle = (ev) => {
    switch (ev.type) {
      case 'status': cpSetStatus(ev.text); break;
      case 'say': cpLine('ai', ev.text); if (ev.last) cpSpeak(ev.text); break;
      case 'tool': cpLine(ev.ok ? 'tool' : 'error', ev.summary + (ev.ok ? '' : ' — ' + String(ev.detail || '').replace(/^ERROR: /, ''))); cpSetStatus('Working…'); break;
      case 'workflow': changed = true; cpApply(ev.workflow); break;
      case 'done':
        cp.history = ev.history || cp.history;
        cp.spent += ev.usd || 0;
        for (const w of ev.warnings || []) cpLine('warn', w);
        break;
      case 'error':
        if (ev.history) cp.history = ev.history;
        cpLine('error', ev.message);
        break;
      default: break;
    }
  };
  try {
    const r = await fetch('/api/copilot/chat', {
      method: 'POST', credentials: 'same-origin', signal: cp.abort.signal,
      headers: { 'content-type': 'application/json', 'x-n8r-csrf': '1' },
      body: JSON.stringify({ workflowId: E.wf.id, workflow: wfPayload(), history: cp.history, message: text, allowRun: cp.allowRun, selectedNode: sel }),
    });
    if (r.status === 401) { location.hash = '#/login'; return; }
    if (!r.ok) { const d = await r.json().catch(() => ({})); throw new Error(d.error || 'HTTP ' + r.status); }
    const reader = r.body.getReader(); const dec = new TextDecoder(); let buf = '';
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i); buf = buf.slice(i + 1);
        if (line.trim()) handle(JSON.parse(line));
      }
    }
  } catch (e) {
    cpLine('error', e.name === 'AbortError' ? 'Stopped.' : e.message);
  } finally {
    cp.busy = false; cp.abort = null;
    if (!changed) cp.undo.pop();
    else { fitView(); toast('Copilot changed the workflow — review it, then Save'); }
    if (E && E.panel === 'copilot') renderSide();
  }
}

// ------------------------------------------------------------------ local speech (Whisper) for the Copilot
// Audio is captured with Web Audio, turned into 16 kHz WAV here, and sent to n8r, which passes it to the
// configured local Whisper server. Nothing goes to a browser vendor's cloud.
const VOICE = { rec: null, handsFree: false, followUntil: 0, busy: false };
const WAKE = /^(hey |ok |okay )?(co-?pilot|copilot|n8r|n 8 r|n eight r|and eight are|nate are)[,.!?\s]*/i;

class MicRecorder {
  constructor(onChunk) { this.onChunk = onChunk; }
  async start() {
    this.stream = await navigator.mediaDevices.getUserMedia({ audio: { channelCount: 1, echoCancellation: true, noiseSuppression: true } });
    this.ctx = new (window.AudioContext || window.webkitAudioContext)();
    this.rate = this.ctx.sampleRate;
    this.src = this.ctx.createMediaStreamSource(this.stream);
    this.proc = this.ctx.createScriptProcessor(4096, 1, 1);
    this.proc.onaudioprocess = (e) => this.onChunk(new Float32Array(e.inputBuffer.getChannelData(0)));
    this.src.connect(this.proc); this.proc.connect(this.ctx.destination);
  }
  stop() {
    try { this.proc.disconnect(); this.src.disconnect(); this.stream.getTracks().forEach((t) => t.stop()); this.ctx.close(); } catch (_) { /* already stopped */ }
  }
}

const rms = (a) => { let s = 0; for (let i = 0; i < a.length; i++) s += a[i] * a[i]; return Math.sqrt(s / a.length); };

/** Float32 chunks at `rate` → 16 kHz mono 16-bit WAV. */
function toWav(chunks, rate) {
  const len = chunks.reduce((n, c) => n + c.length, 0);
  const all = new Float32Array(len); let o = 0;
  for (const c of chunks) { all.set(c, o); o += c.length; }
  const outLen = Math.floor(len * 16000 / rate);
  const buf = new ArrayBuffer(44 + outLen * 2); const v = new DataView(buf);
  const w = (p, s) => { for (let i = 0; i < s.length; i++) v.setUint8(p + i, s.charCodeAt(i)); };
  w(0, 'RIFF'); v.setUint32(4, 36 + outLen * 2, true); w(8, 'WAVE'); w(12, 'fmt '); v.setUint32(16, 16, true);
  v.setUint16(20, 1, true); v.setUint16(22, 1, true); v.setUint32(24, 16000, true); v.setUint32(28, 32000, true);
  v.setUint16(32, 2, true); v.setUint16(34, 16, true); w(36, 'data'); v.setUint32(40, outLen * 2, true);
  for (let i = 0; i < outLen; i++) {
    const x = i * rate / 16000; const j = Math.floor(x); const f = x - j;
    const s = (all[j] || 0) * (1 - f) + (all[j + 1] || 0) * f;
    v.setInt16(44 + i * 2, Math.max(-1, Math.min(1, s)) * 0x7fff, true);
  }
  return new Blob([buf], { type: 'audio/wav' });
}

async function transcribeWav(blob) {
  const r = await fetch('/api/copilot/transcribe', { method: 'POST', credentials: 'same-origin', headers: { 'content-type': 'audio/wav', 'x-n8r-csrf': '1' }, body: blob });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || 'transcription failed');
  return (d.text || '').trim();
}

/** Simple voice-activity detector: calls onSegment(chunks) for each utterance. */
function makeVad(onSegment, { maxSecs = 30, silenceSecs = 1.0, onLevel } = {}) {
  let floor = 0.01, speaking = false, quiet = 0, seg = [], pre = [], heard = 0;
  return (chunk, rate) => {
    const level = rms(chunk);
    if (onLevel) onLevel(level);
    if (!speaking) floor = floor * 0.95 + level * 0.05;
    const loud = level > Math.max(0.02, floor * 3);
    const secs = chunk.length / rate;
    if (!speaking) {
      pre.push(chunk); if (pre.length > 3) pre.shift();
      if (loud) { speaking = true; seg = [...pre]; quiet = 0; heard = 0; }
      return;
    }
    seg.push(chunk);
    if (loud) { quiet = 0; heard += secs; } else quiet += secs;
    const total = seg.reduce((n, c) => n + c.length, 0) / rate;
    if ((quiet >= silenceSecs && heard > 0.3) || total >= maxSecs) {
      speaking = false; pre = [];
      const done = seg; seg = [];
      if (heard > 0.3) onSegment(done);
    }
  };
}

function voiceStatus(text) {
  if (E && E.cpVoice && document.body.contains(E.cpVoice)) E.cpVoice.textContent = text || '';
}

/** Push-to-talk: record one request, stop on silence, transcribe, send. */
async function voiceOnce() {
  if (VOICE.rec) { VOICE.rec.stop(); VOICE.rec = null; voiceStatus(''); return; }
  let rec;
  const finish = async (chunks) => {
    rec.stop(); VOICE.rec = null;
    voiceStatus('Transcribing…');
    try {
      const text = (await transcribeWav(toWav(chunks, rec.rate))).replace(WAKE, '').trim();
      voiceStatus('');
      if (text) cpSend(text); else cpLine('warn', 'Didn\'t catch that.');
    }
    catch (e) { voiceStatus(''); cpLine('error', e.message); }
  };
  const vad = makeVad((chunks) => finish(chunks), { silenceSecs: 1.2 });
  rec = new MicRecorder((c) => vad(c, rec.rate));
  try { await rec.start(); VOICE.rec = rec; voiceStatus('🎤 Listening… (stops when you pause, click 🎤 to cancel)'); }
  catch (e) { cpLine('error', 'Microphone: ' + e.message); }
}

/** What a hands-free utterance means (port of RustCut's hands_free). */
function heard(text, following) {
  const plain = text.toLowerCase().replace(/[^a-z0-9 ]+/g, ' ').replace(/\s+/g, ' ').trim();
  if (/\b(stop listening|go to sleep|hands free off|goodbye copilot)\b/.test(plain)) return { kind: 'sleep' };
  const m = text.trim().match(WAKE);
  let rest;
  if (m) rest = text.trim().slice(m[0].length);
  else if (following) rest = text.trim();
  else return { kind: 'ignore' };
  rest = rest.replace(/^[,.!?\s]+/, '').trim();
  const r = rest.toLowerCase().replace(/[^a-z]/g, '');
  if (!r) return m ? { kind: 'wake' } : { kind: 'ignore' };
  if (['thatsall', 'thanks', 'thankyou', 'nevermind', 'thatsit', 'allgood', 'imdone'].includes(r)) return { kind: 'done' };
  return { kind: 'command', text: rest };
}

async function toggleHandsFree(on) {
  if (!on) { if (VOICE.rec) VOICE.rec.stop(); VOICE.rec = null; VOICE.handsFree = false; voiceStatus(''); return; }
  let rec;
  const vad = makeVad(async (chunks) => {
    if (window.speechSynthesis && speechSynthesis.speaking) return; // don't hear ourselves
    let text;
    try { text = await transcribeWav(toWav(chunks, rec.rate)); } catch (e) { cpLine('error', e.message); return; }
    if (!text) return;
    const cp = cpState();
    if (cp.busy) {
      if (/\b(stop|cancel|never mind|wait)\b/i.test(text) && cp.abort) cp.abort.abort();
      return;
    }
    const h2 = heard(text, Date.now() < VOICE.followUntil);
    if (h2.kind === 'sleep') { toggleHandsFree(false); renderSide(); cpLine('tool', '👂 Hands-free off'); return; }
    if (h2.kind === 'wake') { VOICE.followUntil = Date.now() + 8000; voiceStatus('💬 Go ahead — no need to say "Copilot"'); return; }
    if (h2.kind === 'done') { VOICE.followUntil = 0; voiceStatus('👂 Say "Copilot, …"'); return; }
    if (h2.kind === 'command') {
      voiceStatus('👂 Working… say "Copilot, stop" to cancel');
      await cpSend(h2.text);
      VOICE.followUntil = Date.now() + 8000;
      voiceStatus('💬 Go ahead — no need to say "Copilot"');
      setTimeout(() => { if (Date.now() >= VOICE.followUntil && VOICE.handsFree) voiceStatus('👂 Say "Copilot, …"'); }, 8100);
    }
  }, { silenceSecs: 0.9, maxSecs: 20 });
  rec = new MicRecorder((c) => vad(c, rec.rate));
  try { await rec.start(); VOICE.rec = rec; VOICE.handsFree = true; voiceStatus('👂 Say "Copilot, …"'); }
  catch (e) { VOICE.handsFree = false; cpLine('error', 'Microphone: ' + e.message); }
}

function cpMic(input) {
  const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
  const rec = new SR();
  rec.lang = navigator.language || 'en-US';
  rec.interimResults = true;
  rec.onresult = (e) => { input.value = [...e.results].map((r) => r[0].transcript).join(''); };
  rec.onend = () => { if (input.value.trim()) cpSend(input.value); };
  rec.onerror = (e) => cpLine('error', 'Microphone: ' + e.error);
  rec.start();
  cpLine('tool', '🎤 listening… (stops when you pause)');
}

function renderCopilot() {
  const cp = cpState();
  const info = S.copilotInfo || { enabled: false, label: 'off', settings: {} };
  const log = h('div', { class: 'cp-log' });
  E.cpLog = log;
  if (!cp.log.length) {
    log.append(h('div', { class: 'cp-examples' },
      h('div', { class: 'help' }, 'Tell the Copilot what to build or change — it edits the canvas live. Try:'),
      CP_EXAMPLES.map((x) => h('button', { class: 'cp-example', onclick: () => cpSend(x) }, x)),
      h('div', { class: 'help' }, 'Quick commands run instantly: run, save, undo, fit, activate, clear.')));
  }
  for (const l of cp.log) log.append(cpLineEl(l));
  const input = h('textarea', {
    class: 'cp-input', rows: 3, placeholder: 'Ask the Copilot…  (Enter sends, Shift+Enter new line)', value: cp.input,
    oninput: (e) => { cp.input = e.target.value; },
    onkeydown: (e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); cpSend(input.value); } },
  });
  E.cpInput = input;
  E.cpStatus = h('div', { class: 'cp-status hidden' });
  const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
  const mic = info.speech
    ? h('button', { title: 'Speak a request — transcribed by your local Whisper server (stops when you pause)', onclick: voiceOnce }, '🎤')
    : (info.settings && info.settings.voiceInput && SR
      ? h('button', { title: 'Speak a request (audio is processed by your browser\'s speech service)', onclick: () => cpMic(input) }, '🎤') : null);
  E.cpVoice = h('div', { class: 'cp-voice' });
  const check = (label, key, title) => h('label', { class: 'switch cp-opt', title },
    h('input', { type: 'checkbox', checked: cp[key], onchange: (e) => { cp[key] = e.target.checked; } }), label);
  E.sideBody.replaceChildren(...[
    h('div', { class: 'cp-head' },
      h('span', { class: 'badge' + (info.enabled ? ' on' : '') }, info.label),
      cp.spent > 0 ? h('span', { class: 'help' }, `$${cp.spent.toFixed(4)} this session`) : null,
      h('span', { class: 'spacer' }),
      h('button', { class: 'small', title: 'Undo the Copilot\'s last change (Ctrl+Z)', disabled: !cp.undo.length, onclick: cpUndo }, '↩ Undo'),
      h('button', { class: 'small', title: 'Clear the conversation', onclick: cpClear }, '🗑')),
    !info.enabled ? h('div', { class: 'card help' }, 'The Copilot is off. An admin can turn it on in Settings → AI Copilot.') : null,
    info.settings && info.settings.backend === 'openai'
      ? h('div', { class: 'help' }, 'Cloud model: it sees workflow structure only — never item values, test data or secrets. Don\'t type patient details into the chat.') : null,
    log, E.cpStatus,
    h('div', { class: 'cp-compose' }, input, mic),
    h('div', { class: 'row', style: { flexWrap: 'wrap', gap: '12px', marginTop: '6px' } },
      check('Allow test runs', 'allowRun', 'Let the Copilot execute the draft to check its work (real HTTP calls happen)'),
      check('Speak replies', 'speak', 'Read replies aloud with your browser\'s voice'),
      info.speech ? h('label', { class: 'switch cp-opt', title: 'Always listening: say "Copilot, …". Right after a reply you can keep talking. Say "stop listening" to turn it off.' },
        h('input', { type: 'checkbox', checked: VOICE.handsFree, onchange: (e) => toggleHandsFree(e.target.checked) }), '👂 Hands-free') : null),
    E.cpVoice,
  ].filter(Boolean));
  if (cp.busy) cpSetStatus(cp.status);
  log.scrollTop = log.scrollHeight;
}

// ------------------------------------------------------------------ executions
async function executionsPage(params) {
  const wfId = params.get('workflowId');
  const list = await api('GET', '/executions' + (wfId ? '?workflowId=' + encodeURIComponent(wfId) : ''));
  const detail = h('div', {});
  const show = async (x) => {
    const e = await api('GET', '/executions/' + x.id);
    detail.replaceChildren(h('div', { class: 'card' },
      h('h3', { style: { marginTop: 0 } }, `${e.workflowName} — `, statusBadge(e.status)),
      h('div', { class: 'help' }, `Execution ${e.id} · ${e.mode} · started ${fmtTime(e.startedAt)} · finished ${fmtTime(e.finishedAt)}`),
      e.error ? h('pre', { class: 'json', style: { background: '#450a0a' } }, e.error) : null,
      !e.nodeRuns ? h('div', { class: 'help' }, 'Execution data was not saved (see N8R_SAVE_EXECUTION_DATA).') :
        e.nodeRuns.map((r) => h('details', {},
          h('summary', {}, `${r.nodeName} — ${r.error ? 'error' : r.outputs.map((o) => o.length).join('/') + ' items'} (${r.durationMs} ms)`),
          h('pre', { class: 'json' }, r.error ? r.error : pretty(r.outputs)))),
      h('div', { class: 'row', style: { marginTop: '10px' } },
        h('button', { class: 'small', onclick: () => { location.hash = '#/workflow/' + e.workflowId; } }, 'Open workflow'),
        h('button', { class: 'small danger', onclick: async () => { if (confirm('Delete this execution record?')) { await api('DELETE', '/executions/' + e.id); route(); } } }, 'Delete record'))));
    detail.scrollIntoView({ behavior: 'smooth' });
  };
  shell('executions', h('div', { class: 'page' },
    h('h1', {}, 'Executions', wfId ? h('button', { class: 'small', onclick: () => { location.hash = '#/executions'; } }, 'Show all') : null,
      h('span', { class: 'spacer' }), h('button', { class: 'small', onclick: route }, 'Refresh')),
    list.length === 0 ? h('div', { class: 'card empty' }, 'No executions yet.') :
      h('table', {},
        h('tr', {}, h('th', {}, 'Workflow'), h('th', {}, 'Status'), h('th', {}, 'Mode'), h('th', {}, 'Started'), h('th', {}, 'Error')),
        list.map((x) => h('tr', { class: 'click', onclick: () => show(x) },
          h('td', {}, x.workflowName), h('td', {}, statusBadge(x.status)), h('td', {}, x.mode),
          h('td', {}, fmtTime(x.startedAt)), h('td', {}, x.error ? x.error.slice(0, 90) : '')))),
    h('div', { style: { marginTop: '16px' } }, detail)));
}

// ------------------------------------------------------------------ credentials
async function credentialsPage() {
  const [list, types] = await Promise.all([api('GET', '/credentials'), api('GET', '/credential-types')]);
  S.creds = list; S.credTypes = types;
  const formBox = h('div', {});
  const openForm = (existing) => {
    let type = existing ? existing.type : types[0].type;
    const name = h('input', { value: existing ? existing.name : '' });
    const fieldsBox = h('div', {});
    const inputs = {};
    const drawFields = () => {
      const t = types.find((x) => x.type === type);
      fieldsBox.replaceChildren(...t.fields.flatMap((f) => {
        inputs[f.name] = f.multiline
          ? h('textarea', { rows: 4, autocomplete: 'off', placeholder: existing ? '(re-enter value)' : '', spellcheck: 'false' })
          : h('input', { type: f.secret ? 'password' : 'text', autocomplete: 'off', placeholder: existing ? '(re-enter value)' : '' });
        return [h('label', {}, f.label), inputs[f.name]];
      }));
    };
    const typeSel = h('select', { disabled: !!existing, onchange: (e) => { type = e.target.value; drawFields(); } },
      types.map((t) => h('option', { value: t.type, selected: t.type === type ? 'selected' : null }, t.displayName)));
    drawFields();
    const submit = async () => {
      const data = {};
      for (const [k, el] of Object.entries(inputs)) data[k] = el.value;
      try {
        if (existing) await api('PUT', '/credentials/' + existing.id, { name: name.value, type, data });
        else await api('POST', '/credentials', { name: name.value, type, data });
        toast('Credential saved (encrypted)'); route();
      } catch (e) { toast(e.message, true); }
    };
    formBox.replaceChildren(h('div', { class: 'card', style: { maxWidth: '520px' } },
      h('h3', { style: { marginTop: 0 } }, existing ? 'Update credential' : 'New credential'),
      h('label', {}, 'Name'), name, h('label', {}, 'Type'), typeSel, fieldsBox,
      h('div', { class: 'help' }, 'Values are encrypted with AES-256-GCM and are never shown again or returned by the API.'),
      h('div', { class: 'row', style: { marginTop: '12px' } },
        h('button', { class: 'primary', onclick: submit }, 'Save'),
        h('button', { onclick: () => formBox.replaceChildren() }, 'Cancel'))));
  };
  shell('credentials', h('div', { class: 'page' },
    h('h1', {}, 'Credentials', h('span', { class: 'spacer' }), h('button', { class: 'primary', onclick: () => openForm(null) }, '+ New credential')),
    formBox,
    list.length === 0 ? h('div', { class: 'card empty' }, 'No credentials stored.') :
      h('table', {},
        h('tr', {}, h('th', {}, 'Name'), h('th', {}, 'Type'), h('th', {}, 'Updated'), h('th', {}, 'Your access'), h('th', {}, '')),
        list.map((c) => h('tr', {},
          h('td', {}, h('b', {}, c.name)), h('td', {}, c.type), h('td', {}, fmtTime(c.updatedAt)), h('td', {}, c.myRole),
          c.myRole !== 'owner' ? h('td', {}, h('span', { class: 'help' }, 'can use in workflows')) : h('td', {}, h('div', { class: 'row' },
            h('button', { class: 'small', onclick: () => formBox.replaceChildren(h('div', { style: { maxWidth: '520px' } }, h('h3', {}, `Share "${c.name}"`), sharingCard('credential', c.id))) }, 'Share'),
            h('button', { class: 'small', onclick: () => openForm(c) }, 'Update'),
            h('button', { class: 'small danger', onclick: async () => { if (confirm(`Delete credential "${c.name}"?`)) { await api('DELETE', '/credentials/' + c.id); route(); } } }, 'Delete'))))))));
}

// ------------------------------------------------------------------ variables
async function variablesPage() {
  const list = await api('GET', '/variables');
  const isAdmin = S.me.role === 'admin';
  const key = h('input', { placeholder: 'KEY (letters, digits, _)' });
  const val = h('input', { placeholder: 'value' });
  const desc = h('input', { placeholder: 'description (optional)' });
  const saveVar = async (k, v, d) => {
    try { await api('PUT', '/variables/' + encodeURIComponent(k), { value: v, description: d }); toast('Saved'); route(); } catch (e) { toast(e.message, true); }
  };
  shell('variables', h('div', { class: 'page' },
    h('h1', {}, 'Variables'),
    h('div', { class: 'help', style: { marginBottom: '12px' } },
      'Use them in any parameter as {{ $vars.KEY }} — e.g. base URLs or IDs that differ between test and production. ',
      'An environment variable N8R_VAR_KEY on the server overrides the stored value. Don\'t store secrets here; use Credentials.'),
    isAdmin ? h('div', { class: 'card' }, h('div', { class: 'row' }, key, val, desc,
      h('button', { class: 'primary', onclick: () => saveVar(key.value.trim(), val.value, desc.value) }, 'Add'))) : null,
    list.length === 0 ? h('div', { class: 'card empty' }, 'No variables yet.') :
      h('table', {},
        h('tr', {}, h('th', {}, 'Key'), h('th', {}, 'Value'), h('th', {}, 'Description'), h('th', {}, 'Source'), h('th', {}, '')),
        list.map((v) => {
          const vi = h('input', { value: v.value, disabled: !isAdmin || v.source === 'environment' });
          return h('tr', {},
            h('td', {}, h('code', {}, v.key)), h('td', {}, vi), h('td', {}, v.description || ''), h('td', {}, v.source),
            h('td', {}, isAdmin && v.source !== 'environment' ? h('div', { class: 'row' },
              h('button', { class: 'small', onclick: () => saveVar(v.key, vi.value, v.description || '') }, 'Save'),
              h('button', { class: 'small danger', onclick: async () => { if (confirm(`Delete ${v.key}?`)) { await api('DELETE', '/variables/' + encodeURIComponent(v.key)); route(); } } }, 'Delete')) : ''));
        }))));
}

// ------------------------------------------------------------------ settings / users / audit
async function copilotSettingsCard(isAdmin) {
  const info = await api('GET', '/copilot/settings');
  S.copilotInfo = info;
  const st = { ...info.settings };
  const card = h('div', { class: 'card', style: { maxWidth: '640px' } });
  if (!isAdmin) {
    card.append(h('h3', { style: { marginTop: 0 } }, '✨ AI Copilot'), h('div', { class: 'help' }, `Model: ${info.label}. Only admins can change Copilot settings.`));
    return card;
  }
  const inp = (key, ph) => h('input', { value: st[key] || '', placeholder: ph || '', oninput: (e) => { st[key] = e.target.value.trim(); } });
  const keyIn = h('input', { type: 'password', autocomplete: 'off', placeholder: info.hasKey ? `stored ✓ (${info.keySource}) — leave blank to keep` : 'sk-or-…' });
  const result = h('div', { class: 'help' });
  const local = h('div', {}, h('label', {}, 'Ollama URL'), inp('ollamaUrl', 'http://127.0.0.1:11434'),
    h('label', {}, 'Model (must support tools)'), inp('ollamaModel', 'qwen3:8b'),
    h('div', { class: 'help' }, 'Runs on your own hardware — nothing leaves your network. Install Ollama, then `ollama pull qwen3:8b`.'));
  const cloud = h('div', {}, h('label', {}, 'API base URL (OpenAI-compatible)'), inp('apiUrl', 'https://openrouter.ai/api/v1'),
    h('label', {}, 'Model'), inp('apiModel', 'google/gemini-3.8-flash'),
    h('label', {}, 'API key (stored encrypted)'), keyIn,
    h('div', { class: 'help', style: { color: 'var(--err)' } }, 'Cloud models receive workflow structure and what users type into the Copilot. Which workflows may use them is set under PHI protection below.'));
  const show = () => { local.classList.toggle('hidden', st.backend !== 'ollama'); cloud.classList.toggle('hidden', st.backend !== 'openai'); };
  const backend = h('select', { onchange: (e) => { st.backend = e.target.value; show(); } },
    [['off', 'Off'], ['ollama', 'Local model (Ollama) — recommended for PHI'], ['openai', 'Cloud / OpenAI-compatible API (OpenRouter, Azure OpenAI, LM Studio…)']]
      .map(([v, l]) => h('option', { value: v, selected: st.backend === v ? 'selected' : null }, l)));
  const cb = (key, label, help) => [h('label', { class: 'switch', style: { marginTop: '10px' } },
    h('input', { type: 'checkbox', checked: !!st[key], onchange: (e) => { st[key] = e.target.checked; } }), label), h('div', { class: 'help' }, help)];
  card.append(
    h('h3', { style: { marginTop: 0 } }, '✨ AI Copilot'),
    h('div', { class: 'help' }, `Currently: ${info.label}`),
    h('label', {}, 'Model'), backend, local, cloud,
    ...cb('shareData', 'Let a local model see item values from runs', 'Only ever applies to the local (Ollama) model. Cloud models never receive item values, test data or response bodies — only the workflow\'s structure and field names.'),
    h('label', {}, 'Speech-to-text server (local Whisper) — optional'), inp('whisperUrl', 'http://127.0.0.1:8080/inference  or  http://127.0.0.1:8000/v1/audio/transcriptions'),
    h('label', {}, 'Whisper model (OpenAI-compatible servers)'), inp('whisperModel', 'whisper-1'),
    h('label', {}, 'Vision model for scanned documents (Ollama)'), inp('visionModel', 'qwen2.5vl:7b'),
    h('div', { class: 'help' }, 'Reads scanned PDF pages and photos in Extract from Document. Install with `ollama pull qwen2.5vl:7b`. With a cloud model allowed for the workflow, the cloud model (or the node\'s override) is used instead — it must accept images.'),
    h('div', { class: 'help' }, 'Enables 🎤 and 👂 hands-free in the Copilot with audio transcribed on your own server (whisper.cpp or faster-whisper). Audio isn\'t stored.'),
    h('h4', { style: { marginBottom: '4px' } }, '🛡 PHI protection (cloud models)'),
    ...cb('phiByDefault', 'Treat every workflow as containing PHI', 'Recommended. Cloud AI is only used on workflows an admin has marked "Verified: no PHI" (workflow panel). Turn off to rely on the "Contains PHI" tag alone.'),
    h('label', {}, 'AI on PHI workflows'),
    (() => {
      const sel = h('select', { onchange: (e) => {
        if (e.target.value === 'cloud' && !st.cloudBaa) { toast('Tick the BAA confirmation below first', true); e.target.value = st.phiRoute; return; }
        st.phiRoute = e.target.value;
      } }, [['local', 'Use the local model (Ollama) instead — recommended'], ['block', 'Block AI on PHI workflows'], ['cloud', 'Use the cloud model (requires a BAA)']]
        .map(([v, l]) => h('option', { value: v, selected: (st.phiRoute || 'local') === v ? 'selected' : null }, l)));
      return sel;
    })(),
    ...cb('cloudBaa', 'Our organisation has a signed BAA with this provider and every model provider it routes to', 'Required before PHI workflows may use the cloud model. With OpenRouter, n8r always requires zero-data-retention providers (data_collection=deny, zdr). Also add the API host to the PHI-approved hosts under Outbound network.'),
    ...cb('voiceInput', 'Show the 🎤 button', 'Uses the browser\'s speech recognition; Chrome and Edge send the audio to Google/Microsoft.'),
    h('div', { class: 'row', style: { marginTop: '12px' } },
      h('button', { class: 'primary', onclick: async () => {
        try {
          const r = await api('PUT', '/copilot/settings', { settings: st, apiKey: keyIn.value || null });
          S.copilotInfo = r; keyIn.value = ''; result.textContent = `Saved. Now: ${r.label}`; toast('Copilot settings saved');
        } catch (e) { result.textContent = e.message; }
      } }, 'Save'),
      h('button', { onclick: async () => { result.textContent = 'Testing…'; const r = await api('POST', '/copilot/test'); result.textContent = (r.ok ? '✓ ' : '✕ ') + r.message; } }, 'Test connection'),
      info.hasKey && info.keySource && info.keySource.startsWith('n8r') ? h('button', { class: 'danger', onclick: async () => {
        const r = await api('PUT', '/copilot/settings', { settings: st, clearKey: true }); S.copilotInfo = r; toast('API key removed'); route();
      } }, 'Remove stored key') : null),
    result);
  show();
  return card;
}

function mfaCard() {
  const card = h('div', { class: 'card' });
  const me = S.me;
  const title = h('h3', { style: { marginTop: 0 } }, 'Two-factor authentication');
  if (me.authSource === 'oidc') {
    card.append(title, h('div', { class: 'help' }, 'You sign in with single sign-on; your organisation\'s MFA applies.'));
    return card;
  }
  if (me.mfaEnabled) {
    const pw = h('input', { type: 'password', placeholder: 'your password', autocomplete: 'current-password' });
    card.append(title, h('div', {}, h('span', { class: 'badge on' }, '✓ On'), ' Codes from your authenticator app are required at sign-in.'),
      h('label', {}, 'Turn off (confirm with your password)'), h('div', { class: 'row' }, pw,
        h('button', { class: 'danger', onclick: async () => {
          try { await api('POST', '/auth/mfa/disable', { password: pw.value }); S.me.mfaEnabled = false; toast('Two-factor authentication turned off'); route(); } catch (e) { toast(e.message, true); }
        } }, 'Turn off')));
    return card;
  }
  const required = S.setup && S.setup.requireMfa;
  card.append(title,
    required ? h('div', { class: 'notice' }, 'Required by your organisation — set it up to continue using n8r.') : null,
    h('div', { class: 'help' }, 'Protect your account with an authenticator app (Microsoft Authenticator, Google Authenticator, 1Password…).'),
    h('button', { class: 'primary', style: { marginTop: '10px' }, onclick: async () => {
      try {
        const s = await api('POST', '/auth/mfa/setup');
        const code = h('input', { inputmode: 'numeric', placeholder: '6-digit code', autocomplete: 'one-time-code' });
        card.replaceChildren(title,
          h('div', { class: 'help' }, '1. Scan this QR code with your authenticator app (or enter the key by hand).'),
          h('img', { src: 'data:image/svg+xml;base64,' + btoa(s.qrSvg), width: 200, height: 200, alt: 'QR code for your authenticator app' }),
          h('div', { class: 'webhook-url' }, s.secret.replace(/(.{4})/g, '$1 ').trim()),
          h('label', {}, '2. Enter the code it shows'), h('div', { class: 'row' }, code,
            h('button', { class: 'primary', onclick: async () => {
              try {
                const r = await api('POST', '/auth/mfa/enable', { code: code.value });
                S.me.mfaEnabled = true;
                card.replaceChildren(title, h('div', { class: 'notice' }, 'Two-factor authentication is on. Save these recovery codes somewhere safe — each works once if you lose your phone. They won\'t be shown again.'),
                  h('pre', { class: 'json' }, r.recoveryCodes.join('\n')),
                  h('button', { onclick: () => route() }, 'Done'));
              } catch (e) { toast(e.message, true); }
            } }, 'Turn on')));
        code.focus();
      } catch (e) { toast(e.message, true); }
    } }, 'Set up two-factor authentication'));
  return card;
}

function outboundCard() {
  const card = h('div', { class: 'card', style: { maxWidth: '900px', marginTop: '20px' } }, h('h3', { style: { marginTop: 0 } }, '🌐 Outbound network'), h('div', { class: 'help' }, 'Loading…'));
  api('GET', '/outbound').then((p) => {
    const hosts = p.hosts.map((x) => ({ ...x }));
    const mode = h('select', {}, [['off', 'Allow any host (PHI-tagged workflows still need PHI-approved hosts)'], ['enforce', 'Only hosts on this list']].map(([v, l]) => h('option', { value: v, selected: p.mode === v ? 'selected' : null }, l)));
    const list = h('div', {});
    const draw = () => list.replaceChildren(
      h('table', {}, h('tr', {}, h('th', {}, 'Host pattern'), h('th', {}, 'Approved for PHI (BAA)'), h('th', {}, 'Note'), h('th', {}, '')),
        hosts.map((x, i) => {
          const env = x.note === 'N8R_OUTBOUND_ALLOWLIST';
          return h('tr', {},
            h('td', {}, h('input', { value: x.pattern, disabled: env, placeholder: 'api.example.org or *.example.org', oninput: (e) => { x.pattern = e.target.value; } })),
            h('td', {}, h('input', { type: 'checkbox', checked: x.phi, disabled: env, onchange: (e) => { x.phi = e.target.checked; } })),
            h('td', {}, h('input', { value: x.note, disabled: env, oninput: (e) => { x.note = e.target.value; } })),
            h('td', {}, env ? h('span', { class: 'help' }, 'from environment') : h('button', { class: 'small', onclick: () => { hosts.splice(i, 1); draw(); } }, '✕')));
        })),
      h('button', { class: 'small', style: { marginTop: '6px' }, onclick: () => { hosts.push({ pattern: '', phi: false, note: '' }); draw(); } }, '+ Add host'));
    draw();
    card.replaceChildren(h('h3', { style: { marginTop: 0 } }, '🌐 Outbound network'),
      h('div', { class: 'help' }, 'Controls which hosts HTTP Request (and future integration nodes) may call. Every redirect hop is checked too; cloud metadata addresses are always blocked.'),
      h('label', {}, 'Mode'), mode, h('label', {}, 'Hosts'), list,
      h('div', { style: { marginTop: '10px' } }, h('button', { class: 'primary', onclick: async () => {
        try { await api('PUT', '/outbound', { mode: mode.value, hosts: hosts.filter((x) => x.pattern.trim()) }); toast('Outbound network policy saved'); } catch (e) { toast(e.message, true); }
      } }, 'Save')));
  });
  return card;
}

function auditToolsCard() {
  const result = h('span', { class: 'help' });
  const from = h('input', { type: 'date', style: { width: '160px' } }), to = h('input', { type: 'date', style: { width: '160px' } });
  const dl = (fmt) => { const q = new URLSearchParams({ format: fmt }); if (from.value) q.set('from', from.value); if (to.value) q.set('to', to.value); location.href = '/api/audit/export?' + q; };
  return h('div', { class: 'card' }, h('div', { class: 'row', style: { flexWrap: 'wrap' } },
    h('button', { onclick: async () => {
      result.textContent = 'Checking…';
      const r = await api('GET', '/audit/verify');
      result.textContent = r.ok ? `✓ Intact — all ${r.rows} entries verify` : `✕ Broken at entry #${r.brokenAt} — the log was altered outside n8r`;
    } }, 'Verify integrity'), result, h('span', { class: 'spacer' }),
    h('span', { class: 'help' }, 'Export from'), from, h('span', { class: 'help' }, 'to'), to,
    h('button', { onclick: () => dl('csv') }, 'Export CSV'), h('button', { onclick: () => dl('json') }, 'Export JSON')),
    h('div', { class: 'help', style: { marginTop: '6px' } }, 'Set N8R_SYSLOG_ADDR to also stream every entry to your SIEM / syslog collector.'));
}

async function settingsPage() {
  const isAdmin = S.me.role === 'admin';
  const cur = h('input', { type: 'password', autocomplete: 'current-password' });
  const nw = h('input', { type: 'password', autocomplete: 'new-password' });
  const pwCard = h('div', { class: 'card', style: { maxWidth: '420px' } },
    h('h3', { style: { marginTop: 0 } }, 'Change your password'),
    h('label', {}, 'Current password'), cur, h('label', {}, 'New password'), nw,
    h('div', { style: { marginTop: '12px' } }, h('button', { class: 'primary', onclick: async () => {
      try { await api('POST', '/auth/password', { currentPassword: cur.value, newPassword: nw.value }); toast('Password changed — please sign in again'); location.hash = '#/login'; }
      catch (e) { toast(e.message, true); }
    } }, 'Change password')));
  const content = [h('h1', {}, 'Settings'), h('div', { class: 'grid2', style: { alignItems: 'start', maxWidth: '1100px' } }, pwCard, mfaCard())];
  const blocked = S.setup && S.setup.requireMfa && S.me.authSource === 'local' && !S.me.mfaEnabled;
  if (blocked) { shell('settings', h('div', { class: 'page' }, ...content)); return; }
  content.push(await copilotSettingsCard(isAdmin));

  if (isAdmin) {
    const [users, audit] = await Promise.all([api('GET', '/users'), api('GET', '/audit?limit=200')]);
    const email = h('input', { type: 'email', placeholder: 'email' });
    const pw = h('input', { type: 'password', placeholder: 'initial password', autocomplete: 'new-password' });
    const role = h('select', {}, h('option', { value: 'member' }, 'member'), h('option', { value: 'admin' }, 'admin'));
    content.push(
      h('h1', { style: { marginTop: '28px' } }, 'Users'),
      h('div', { class: 'card' }, h('div', { class: 'row' }, email, pw, h('div', { style: { width: '160px' } }, role),
        h('button', { class: 'primary', onclick: async () => {
          try { await api('POST', '/users', { email: email.value, password: pw.value, role: role.value }); toast('User created'); route(); }
          catch (e) { toast(e.message, true); }
        } }, 'Add user'))),
      h('table', {},
        h('tr', {}, h('th', {}, 'Email'), h('th', {}, 'Role'), h('th', {}, 'Sign-in'), h('th', {}, 'Status'), h('th', {}, 'Created'), h('th', {}, '')),
        users.map((u) => h('tr', {},
          h('td', {}, u.email), h('td', {}, u.role),
          h('td', {}, u.authSource === 'oidc' ? 'SSO' : (u.mfaEnabled ? 'password + MFA' : 'password')),
          h('td', {}, u.disabled ? statusBadge('disabled') : h('span', { class: 'badge on' }, 'active')),
          h('td', {}, fmtTime(u.createdAt)),
          h('td', {}, u.id === S.me.id ? '' : h('div', { class: 'row' },
            h('button', { class: 'small', onclick: async () => {
              try { await api('POST', `/users/${u.id}/disable`, { disabled: !u.disabled }); route(); } catch (e) { toast(e.message, true); }
            } }, u.disabled ? 'Enable' : 'Disable'),
            u.mfaEnabled ? h('button', { class: 'small', title: 'For a user who lost their phone and recovery codes', onclick: async () => {
              if (!confirm(`Reset two-factor authentication for ${u.email}? They'll need to set it up again.`)) return;
              try { await api('POST', `/users/${u.id}/reset-mfa`); toast('MFA reset'); route(); } catch (e) { toast(e.message, true); }
            } }, 'Reset MFA') : null))))),
      outboundCard(),
      h('h1', { style: { marginTop: '28px' } }, 'Audit log', h('span', { class: 'help' }, 'Most recent 200 events (append-only, hash-chained)')),
      auditToolsCard(),
      h('table', {},
        h('tr', {}, h('th', {}, 'Time'), h('th', {}, 'Actor'), h('th', {}, 'Action'), h('th', {}, 'Target'), h('th', {}, 'Detail'), h('th', {}, 'IP')),
        audit.map((a) => h('tr', {}, h('td', {}, fmtTime(a.ts)), h('td', {}, a.actor), h('td', {}, a.action), h('td', {}, a.target), h('td', {}, a.detail), h('td', {}, a.ip || '')))));
  }
  shell('settings', h('div', { class: 'page' }, ...content));
}

// ------------------------------------------------------------------ router
async function route() {
  const hash = location.hash || '#/workflows';
  const [path, qs] = hash.slice(1).split('?');
  const params = new URLSearchParams(qs || '');
  try {
    if (!S.me) {
      const setup = await api('GET', '/setup');
      S.setup = setup;
      if (setup.needsSetup) return authPage('setup');
      if (path !== '/login') {
        try { S.me = (await api('GET', '/auth/me')).user; } catch (_) { return; }
      } else return authPage('login', params);
    }
    if (path === '/login') { S.me = null; return authPage('login', params); }
    if (!S.nodeTypes.length) S.nodeTypes = await api('GET', '/node-types');
    if (path.startsWith('/workflow/')) return await editorPage(path.slice('/workflow/'.length));
    if (path === '/executions') return await executionsPage(params);
    if (path === '/credentials') return await credentialsPage();
    if (path === '/variables') return await variablesPage();
    if (path === '/dashboard') return await dashboardPage(params);
    if (path === '/settings') return await settingsPage();
    return await workflowsPage();
  } catch (e) { toast(e.message, true); }
}

let lastHash = location.hash;
window.addEventListener('hashchange', () => {
  if (E && E.dirty && lastHash.startsWith('#/workflow/') && !confirm('You have unsaved changes. Leave anyway?')) {
    history.replaceState(null, '', lastHash); return;
  }
  if (!location.hash.startsWith('#/workflow/')) E = null;
  lastHash = location.hash;
  route();
});
window.addEventListener('beforeunload', (e) => { if (E && E.dirty) { e.preventDefault(); e.returnValue = ''; } });
route();
