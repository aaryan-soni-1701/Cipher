// Cipher's page. Everything shown comes from the app's state, streamed by
// /api/events; everything done goes through POST /api/... calls.
//
// Security note: names and file names come from the other device and are
// untrusted. They are only ever inserted as text (textContent), never as
// HTML.

import { decide, pickTarget, dragProgress } from './swipe.mjs';

const $ = (id) => document.getElementById(id);
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');

// ---------- small helpers ----------

function el(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k === 'text') e.textContent = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat()) if (c != null) e.append(c);
  return e;
}

const ICONS = {
  check: 'M5 12.5l4.5 4.5L19 7.5',
  cross: 'M6 6l12 12M18 6L6 18',
  info: 'M12 8h.01M11 12h1v5h1',
  file: 'M7 3h7l5 5v13H7zM14 3v5h5',
  folder: 'M3 6h6l2 2h10v11H3z',
  up: 'M12 19V5M6 11l6-6 6 6',
  lock: 'M7 11V8a5 5 0 0 1 10 0v3M5 11h14v10H5z',
};
function icon(name) {
  const ns = 'http://www.w3.org/2000/svg';
  const s = document.createElementNS(ns, 'svg');
  s.setAttribute('viewBox', '0 0 24 24');
  s.setAttribute('aria-hidden', 'true');
  const p = document.createElementNS(ns, 'path');
  p.setAttribute('d', ICONS[name]);
  p.setAttribute('fill', 'none');
  p.setAttribute('stroke', 'currentColor');
  p.setAttribute('stroke-width', name === 'info' ? '2.4' : '2');
  p.setAttribute('stroke-linecap', 'round');
  p.setAttribute('stroke-linejoin', 'round');
  s.append(p);
  if (name === 'info') {
    const c = document.createElementNS(ns, 'circle');
    c.setAttribute('cx', '12'); c.setAttribute('cy', '12'); c.setAttribute('r', '9');
    c.setAttribute('fill', 'none'); c.setAttribute('stroke', 'currentColor'); c.setAttribute('stroke-width', '2');
    s.append(c);
  }
  return s;
}

// Decimal units, like the MB/s figures.
function fmtBytes(n) {
  if (n >= 1e9) return (n / 1e9).toFixed(n >= 1e10 ? 1 : 2) + ' GB';
  if (n >= 1e6) return (n / 1e6).toFixed(n >= 1e8 ? 0 : 1) + ' MB';
  if (n >= 1e3) return (n / 1e3).toFixed(0) + ' KB';
  return n + ' B';
}
function fmtSpeed(bps) { return (bps / 1e6).toFixed(bps >= 1e8 ? 0 : 1) + ' MB/s'; }
function fmtDur(s) {
  s = Math.max(0, Math.round(s));
  if (s < 60) return s + ' s';
  if (s < 3600) return Math.floor(s / 60) + ' min ' + (s % 60) + ' s';
  return Math.floor(s / 3600) + ' h ' + Math.floor((s % 3600) / 60) + ' min';
}
function plural(n, w) { return n + ' ' + w + (n === 1 ? '' : 's'); }
function initials(name) {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  return ((parts[0] || '?')[0] + (parts.length > 1 ? parts[parts.length - 1][0] : '')).toUpperCase();
}
const AVATAR = ['#b9d6f7', '#fbd0b8', '#b3e9da', '#f9e0a6', '#f6c8da', '#c9c0f4'];
function avatarColor(id) {
  let h = 0;
  for (const ch of id) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  return AVATAR[h % AVATAR.length];
}

async function api(path, body, { quiet = false } = {}) {
  try {
    const r = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body ?? {}),
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) {
      if (!quiet) toast('error', j.error || 'Something went wrong');
      return { ok: false, error: j.error };
    }
    return { ok: true };
  } catch {
    if (!quiet) toast('error', "Can't reach Cipher. Is it still running?");
    return { ok: false };
  }
}

// ---------- toasts ----------

function toast(kind, text) {
  const t = el('div', { class: 'toast ' + kind }, icon(kind === 'ok' ? 'check' : kind === 'error' ? 'cross' : 'info'), el('div', { text }));
  $('toasts').append(t);
  setTimeout(() => t.remove(), kind === 'error' ? 8000 : 5000);
}
const seenNotices = new Set();
let firstState = true;

// ---------- state ----------

let S = null;
let es;
function connect() {
  es = new EventSource('/api/events');
  es.onmessage = (e) => {
    $('offline').hidden = true;
    S = JSON.parse(e.data);
    render();
  };
  es.onerror = () => { $('offline').hidden = false; };
}

function pairedDevices() { return S ? S.devices.filter((d) => d.paired) : []; }
function activeTransfers() {
  return S ? S.transfers.filter((x) => ['connecting', 'waiting', 'active'].includes(x.state)) : [];
}
function sendingNow() { return activeTransfers().some((x) => x.out); }

function render() {
  $('my-name').textContent = S.me.name;
  $('my-name').title = S.me.name; // full name when a narrow screen cuts it short
  for (const n of S.notices) {
    if (!seenNotices.has(n.id)) {
      seenNotices.add(n.id);
      if (!firstState) toast(n.kind, n.text);
    }
  }
  firstState = false;
  const pairingPrompt = S.prompts.some((p) => p.kind === 'number');
  $('pairing-banner').hidden = !S.pairing || pairingPrompt;
  $('pairing-banner').textContent = S.pairing ? 'Connecting to ' + S.pairing + '…' : '';
  trackSpeeds();
  if (!drag && !flying) { renderDevices(); renderCard(); }
  renderMiddle();
  renderPrompts();
  renderPairSheet();
}

// ---------- devices ----------

let selected = null; // device id picked with the arrow keys

function renderDevices() {
  const box = $('devices');
  box.replaceChildren();
  $('no-devices').hidden = S.devices.length > 0;
  const act = activeTransfers();
  for (const d of S.devices) {
    const x = act.find((t) => t.peerId === d.id);
    const av = el('div', { class: 'avatar', text: initials(d.name) });
    av.style.background = avatarColor(d.id);
    if (d.paired) av.append(el('span', { class: 'badge', title: 'Paired' }, icon('lock')));
    let sub = d.paired ? 'Paired' : 'Click to pair';
    if (x) {
      const frac = x.total ? x.done / x.total : 0;
      av.append(ring(frac));
      const sp = speeds.get(x.id);
      sub = x.state === 'active'
        ? Math.floor(frac * 100) + '%' + (sp && sp.now ? ' · ' + fmtSpeed(sp.now) : '')
        : x.state === 'waiting' ? 'Waiting…' : 'Connecting…';
    }
    const b = el('button', {
      class: 'bubble' + (d.online || d.paired ? '' : ' offline-dev') + (selected === d.id ? ' selected' : ''),
      'data-id': d.id,
      'aria-label': d.name + (d.paired ? ', paired' : ', not paired: click to pair'),
      onclick: () => onBubble(d),
    }, av, el('span', { class: 'bubble-name', text: d.name }), el('span', { class: 'bubble-sub', text: sub }));
    box.append(b);
  }
}

function ring(frac) {
  const ns = 'http://www.w3.org/2000/svg';
  const s = document.createElementNS(ns, 'svg');
  s.setAttribute('class', 'ring');
  s.setAttribute('viewBox', '0 0 86 86');
  const r = 40, c = 2 * Math.PI * r;
  for (const cls of ['track', 'bar']) {
    const k = document.createElementNS(ns, 'circle');
    k.setAttribute('class', cls);
    k.setAttribute('cx', '43'); k.setAttribute('cy', '43'); k.setAttribute('r', String(r));
    if (cls === 'bar') {
      k.setAttribute('stroke-dasharray', String(c));
      k.setAttribute('stroke-dashoffset', String(c * (1 - Math.min(1, frac))));
    }
    s.append(k);
  }
  return s;
}

function onBubble(d) {
  if (!d.paired) { api('/api/pair', { id: d.id }); return; }
  selected = selected === d.id ? null : d.id;
  renderDevices();
  $('card').focus();
}

// ---------- the staged card and swipe-to-send ----------

let drag = null;
let flying = false;
let preparing = null; // text while dropped files are being copied

function renderCard() {
  const card = $('card');
  const staged = S.staged;
  const out = activeTransfers().find((x) => x.out);
  $('dropzone').hidden = staged.length > 0 || !!out || !!preparing;
  card.hidden = !(staged.length > 0 || out || preparing);
  $('pick-row').hidden = !S.pickers;
  if (card.hidden) return;
  card.classList.toggle('sending', !!out || !!preparing);
  const items = $('card-items');
  items.replaceChildren();
  const hint = $('card-hint');
  hint.replaceChildren();
  $('card-add').hidden = $('card-clear').hidden = !!out || !!preparing;
  if (preparing) {
    $('card-title').textContent = preparing;
    return;
  }
  if (out) {
    $('card-title').textContent = 'Sending to ' + out.peer + '…';
    hint.append(el('span', { text: 'Progress is shown above.' }));
    return;
  }
  const files = staged.reduce((a, s) => a + s.files, 0);
  const size = staged.reduce((a, s) => a + s.size, 0);
  $('card-title').textContent = plural(files, 'file') + ' · ' + fmtBytes(size);
  for (const s of staged) {
    items.append(el('span', { class: 'chip', title: s.name },
      icon(s.files === 1 && !s.name.includes('/') ? 'file' : 'folder'),
      el('span', { text: s.name }),
      el('button', { 'aria-label': 'Remove ' + s.name, text: '×', onclick: () => api('/api/unstage', { id: s.id }) })));
  }
  if (pairedDevices().length === 0) {
    hint.append(el('span', { text: 'Pair a device first (click it above), then swipe this card up to send.' }));
  } else {
    hint.append(icon('up'), el('span', { text: 'Swipe up to send' }),
      el('span', { class: 'muted', text: '· or press ' }), el('kbd', { text: '↑' }));
    hint.firstChild.classList.add('arrow');
  }
  card.setAttribute('aria-label', $('card-title').textContent + '. Press the up arrow to send' +
    (pairedDevices().length > 1 ? '; left and right arrows choose the device.' : '.'));
}

function targets() {
  return pairedDevices().map((d) => {
    const b = document.querySelector('.bubble[data-id="' + CSS.escape(d.id) + '"]');
    if (!b) return null;
    const r = b.querySelector('.avatar').getBoundingClientRect();
    return { id: d.id, x: r.left + r.width / 2, y: r.top + r.height / 2, el: b };
  }).filter(Boolean);
}

function blocked() {
  const c = $('card');
  c.classList.remove('shake');
  void c.offsetWidth; // restart the animation
  c.classList.add('shake');
  toast('info', 'Pair a device first: click a nearby device, or use "Pair a device".');
}

function highlight(id) {
  for (const b of document.querySelectorAll('.bubble')) b.classList.toggle('target', b.dataset.id === id);
}

function guide(card, t, progress) {
  const line = $('guide-line');
  if (!t) { line.style.opacity = '0'; return; }
  const r = card.getBoundingClientRect();
  line.setAttribute('x1', String(r.left + r.width / 2));
  line.setAttribute('y1', String(r.top));
  line.setAttribute('x2', String(t.x));
  line.setAttribute('y2', String(t.y + 44));
  line.style.opacity = String(0.25 + 0.75 * progress);
}

const card = $('card');
card.addEventListener('pointerdown', (e) => {
  if (e.button !== 0 || e.target.closest('button') || card.classList.contains('sending')) return;
  const ts = targets();
  if (ts.length === 0) { blocked(); return; }
  card.setPointerCapture(e.pointerId);
  drag = { id: e.pointerId, startX: e.clientX, startY: e.clientY, targets: ts, samples: [{ t: e.timeStamp, y: e.clientY }] };
  card.classList.remove('spring', 'shake');
  card.classList.add('dragging');
});

card.addEventListener('pointermove', (e) => {
  if (!drag || e.pointerId !== drag.id) return;
  const dy = e.clientY - drag.startY;
  const dx = (e.clientX - drag.startX) * 0.35;
  const p = dragProgress(drag.startY, e.clientY, innerHeight);
  card.style.transform = `translate(${dx}px, ${dy < 0 ? dy : dy * 0.3}px) scale(${1 - 0.12 * p})`;
  drag.samples.push({ t: e.timeStamp, y: e.clientY });
  if (drag.samples.length > 30) drag.samples.shift();
  const id = pickTarget(drag.targets, e.clientX);
  highlight(dy < -10 ? id : null);
  guide(card, dy < -10 ? drag.targets.find((t) => t.id === id) : null, p);
});

function endDrag() {
  drag = null;
  card.classList.remove('dragging');
  highlight(null);
  guide(card, null, 0);
}

function springBack() {
  card.classList.add('spring');
  card.style.transform = '';
  setTimeout(() => card.classList.remove('spring'), 500);
}

card.addEventListener('pointerup', (e) => {
  if (!drag || e.pointerId !== drag.id) return;
  const res = decide({ startY: drag.startY, endY: e.clientY, height: innerHeight, samples: drag.samples, targets: drag.targets, x: e.clientX });
  const t = drag.targets.find((x) => x.id === res.target);
  endDrag();
  if (res.action === 'send' && t) send(t);
  else if (res.action === 'blocked') { springBack(); blocked(); }
  else springBack();
});
card.addEventListener('pointercancel', () => { if (drag) { endDrag(); springBack(); } });

// The card flies off toward the device, then the send starts. Swiping only
// creates the offer: the other user still has to accept.
async function send(t) {
  flying = true;
  const r = card.getBoundingClientRect();
  if (reducedMotion.matches) {
    card.classList.add('fade');
    card.style.opacity = '0';
  } else {
    card.classList.add('fly');
    const dx = t.x - (r.left + r.width / 2), dy = t.y - (r.top + r.height / 2);
    card.style.transform = `translate(${dx}px, ${dy}px) scale(.12)`;
    card.style.opacity = '0';
  }
  const res = await api('/api/send', { id: t.id });
  await new Promise((ok) => setTimeout(ok, 380));
  card.classList.remove('fly', 'fade');
  card.style.transform = '';
  card.style.opacity = '';
  flying = false;
  if (!res.ok) springBack();
  if (S) render();
}

card.addEventListener('keydown', (e) => {
  if (card.classList.contains('sending') || !S) return;
  const paired = pairedDevices();
  if (e.key === 'ArrowUp') {
    e.preventDefault();
    if (paired.length === 0) { blocked(); return; }
    const id = paired.some((d) => d.id === selected) ? selected : paired[0].id;
    const t = targets().find((x) => x.id === id);
    if (t) send(t);
  } else if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
    if (paired.length === 0) return;
    e.preventDefault();
    let i = paired.findIndex((d) => d.id === selected);
    i = i < 0 ? 0 : (i + (e.key === 'ArrowRight' ? 1 : paired.length - 1)) % paired.length;
    selected = paired[i].id;
    renderDevices();
  } else if (e.key === 'Escape') {
    selected = null;
    renderDevices();
  }
});

$('card-clear').addEventListener('click', () => api('/api/unstage', { id: 'all' }));
$('card-add').addEventListener('click', () => (S && S.pickers ? api('/api/pick', { folder: false }) : toast('info', 'Drag more files onto the window.')));
$('pick-files').addEventListener('click', () => api('/api/pick', { folder: false }));
$('pick-folder').addEventListener('click', () => api('/api/pick', { folder: true }));

// ---------- dropping files ----------
// Browsers hand the page file contents, never paths, so dropped files are
// copied (streamed) to Cipher first. The Choose buttons avoid that copy.

const overlay = $('drop-overlay');
const hasFiles = (e) => e.dataTransfer && [...e.dataTransfer.types].includes('Files');
addEventListener('dragover', (e) => { if (hasFiles(e)) { e.preventDefault(); overlay.hidden = false; } });
addEventListener('dragleave', (e) => { if (!e.relatedTarget) overlay.hidden = true; });
addEventListener('drop', async (e) => {
  if (!hasFiles(e)) return;
  e.preventDefault();
  overlay.hidden = true;
  if (preparing) { toast('info', 'Still preparing the last drop…'); return; }
  const list = [];
  const entries = [...e.dataTransfer.items].map((i) => (i.webkitGetAsEntry ? i.webkitGetAsEntry() : null)).filter(Boolean);
  try {
    if (entries.length) {
      for (const en of entries) await walk(en, '', list);
    } else {
      for (const f of e.dataTransfer.files) list.push({ rel: f.name, file: f });
    }
  } catch {
    toast('error', "Couldn't read what was dropped.");
    return;
  }
  upload(list);
});

function readAll(dir) {
  const reader = dir.createReader();
  const all = [];
  return new Promise((resolve, reject) => {
    const next = () => reader.readEntries((batch) => {
      if (!batch.length) resolve(all);
      else { all.push(...batch); next(); }
    }, reject);
    next();
  });
}

async function walk(entry, prefix, out) {
  const rel = prefix + entry.name;
  if (entry.isFile) {
    out.push({ rel, file: await new Promise((ok, bad) => entry.file(ok, bad)) });
  } else if (entry.isDirectory) {
    out.push({ rel, dir: true });
    for (const child of await readAll(entry)) await walk(child, rel + '/', out);
  }
}

async function upload(list) {
  if (!list.length) return;
  const batch = Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => (b % 36).toString(36)).join('');
  const files = list.filter((x) => !x.dir).length;
  let done = 0;
  const setPreparing = () => {
    preparing = 'Preparing ' + (files ? done + ' of ' + plural(files, 'file') : 'folder') + '…';
    if (S && !drag) renderCard();
  };
  setPreparing();
  try {
    for (const x of list) {
      const q = new URLSearchParams({ batch, path: x.rel });
      if (x.dir) q.set('dir', '1');
      const r = await fetch('/api/upload?' + q, { method: 'POST', body: x.dir ? '' : x.file });
      if (!r.ok) {
        const j = await r.json().catch(() => ({}));
        throw new Error(j.error || 'Upload failed');
      }
      if (!x.dir) { done++; setPreparing(); }
    }
    preparing = null;
    await api('/api/upload-done', { batch });
  } catch (err) {
    preparing = null;
    toast('error', String(err.message || err));
  }
  if (S) renderCard();
}

// ---------- middle: transfers, progress and the speed graph ----------

const speeds = new Map(); // transfer id -> { samples, series, now, first }

function trackSpeeds() {
  const t = performance.now();
  for (const x of activeTransfers()) {
    if (x.state !== 'active') continue;
    let s = speeds.get(x.id);
    if (!s) { s = { samples: [], series: [], now: 0, first: { t, done: x.done }, peak: 0 }; speeds.set(x.id, s); }
    s.samples.push({ t, done: x.done });
    while (s.samples.length > 2 && t - s.samples[0].t > 3000) s.samples.shift();
    const old = s.samples.find((p) => t - p.t <= 1200) || s.samples[0];
    s.now = t > old.t ? ((x.done - old.done) / (t - old.t)) * 1000 : 0;
    const last = s.series[s.series.length - 1];
    if (!last || t - last.t >= 250) s.series.push({ t, v: s.now });
    while (s.series.length && t - s.series[0].t > 60000) s.series.shift();
    s.peak = Math.max(s.peak, s.now);
    s.avg = t > s.first.t ? ((x.done - s.first.done) / (t - s.first.t)) * 1000 : 0;
  }
}

let panel = null; // { id, root, parts }

function renderMiddle() {
  const mid = $('middle');
  const act = activeTransfers()[0];
  const recent = S.transfers.filter((x) => !['connecting', 'waiting', 'active'].includes(x.state)).reverse().slice(0, 6);
  if (!act) panel = null;
  else if (!panel || panel.id !== act.id) panel = buildPanel(act);
  const kids = [];
  if (panel) { updatePanel(panel, act); kids.push(panel.root); }
  if (recent.length) kids.push(historyPanel(recent));
  if (!kids.length) {
    const hint = !S.devices.length ? 'Waiting for another device…'
      : !pairedDevices().length ? 'Click a device above to pair with it.'
      : S.staged.length ? 'Swipe the card up toward a device to send.'
      : 'Drop files below, then swipe the card up toward a device.';
    kids.push(el('p', { class: 'hint-idle', text: hint }));
  }
  // Keep the live panel's elements (and its canvas) in place.
  if (mid.firstChild !== kids[0] || mid.childNodes.length !== kids.length) mid.replaceChildren(...kids);
  else if (kids[1]) mid.replaceChild(kids[1], mid.childNodes[1]);
}

function buildPanel(x) {
  const p = { id: x.id };
  p.title = el('span', { class: 'panel-title' });
  p.cancel = el('button', { class: 'btn small danger', text: 'Cancel', onclick: () => api('/api/cancel', { id: x.id }) });
  p.state = el('div', { class: 'state-line' });
  p.bar = el('div', { class: 'bar-inner' });
  p.pct = el('strong'); p.amount = el('strong'); p.now = el('strong'); p.avg = el('strong'); p.peak = el('strong'); p.eta = el('strong');
  p.canvas = el('canvas', { class: 'graph', role: 'img', 'aria-label': 'Transfer speed over the last minute' });
  p.tip = el('div', { class: 'graph-tip', hidden: true });
  p.files = el('ul', { class: 'files', 'aria-label': 'Files' });
  p.more = el('div', { class: 'more-files' });
  p.root = el('div', { class: 'panel' },
    el('div', { class: 'panel-head' }, p.title, p.cancel),
    p.state,
    el('div', { class: 'bar-outer' }, p.bar),
    p.stats = el('div', { class: 'stats' },
      el('span', {}, p.pct, ' · ', p.amount),
      el('span', {}, 'Now ', p.now),
      el('span', {}, 'Average ', p.avg),
      el('span', {}, 'Peak ', p.peak),
      el('span', {}, p.eta)),
    p.graphWrap = el('div', { class: 'graph-wrap' }, p.canvas, p.tip),
    p.files, p.more);
  p.canvas.addEventListener('pointermove', (e) => { p.hoverX = e.offsetX; drawGraph(p); });
  p.canvas.addEventListener('pointerleave', () => { p.hoverX = null; drawGraph(p); });
  return p;
}

function updatePanel(p, x) {
  p.title.textContent = (x.out ? 'Sending to ' : 'Receiving from ') + x.peer;
  p.state.textContent = {
    connecting: 'Connecting…',
    waiting: x.out ? 'Waiting for ' + x.peer + ' to accept…' : 'Waiting for you to accept…',
    active: (x.out ? 'Encrypted, straight to ' : 'Encrypted, straight from ') + x.peer + '. Each file is checked (BLAKE3) on arrival.',
  }[x.state] || '';
  const frac = x.total ? x.done / x.total : 0;
  p.bar.style.width = (frac * 100).toFixed(1) + '%';
  p.pct.textContent = Math.floor(frac * 100) + '%';
  p.amount.textContent = fmtBytes(x.done) + ' of ' + fmtBytes(x.total);
  const s = speeds.get(x.id);
  p.now.textContent = s ? fmtSpeed(s.now) : '–';
  p.avg.textContent = s && s.avg ? fmtSpeed(s.avg) : '–';
  p.peak.textContent = s && s.peak ? fmtSpeed(s.peak) : '–';
  const recentSpeed = s ? (s.now * 0.5 + (s.avg || s.now) * 0.5) : 0;
  p.eta.textContent = x.state === 'active' && recentSpeed > 0 ? 'about ' + fmtDur((x.total - x.done) / recentSpeed) + ' left' : '';
  p.series = s ? s.series : [];
  const live = x.state === 'active';
  p.stats.hidden = p.graphWrap.hidden = p.bar.parentNode.hidden = !live;
  if (live) drawGraph(p);
  p.files.replaceChildren(...x.files.map((f) => {
    const mini = el('div');
    mini.style.width = (f.size ? (f.done / f.size) * 100 : (f.state === 'verified' ? 100 : 0)).toFixed(1) + '%';
    const mark = el('span', { class: 'mark' + (f.state === 'verified' ? ' ok' : f.state === 'failed' ? ' bad' : ''),
      title: f.state === 'verified' ? 'Verified' : f.state === 'failed' ? 'Failed its integrity check' : '' });
    if (f.state === 'verified') mark.append(icon('check'));
    if (f.state === 'failed') mark.append(icon('cross'));
    return el('li', {}, el('span', { class: 'fname', title: f.path, text: f.path }), el('div', { class: 'mini' }, mini), mark);
  }));
  p.files.hidden = x.files.length === 0;
  p.more.textContent = x.moreFiles ? '…and ' + plural(x.moreFiles, 'more file') + ' (' + x.verified + ' verified so far)' : '';
}

// Speed over the last minute: one series, so no legend. Thin 2px line, a
// 10% wash under it, a recessive baseline and top gridline, and a hover
// crosshair with a tooltip. The numbers beside it (now, average, peak) are
// the readout for anyone who can't see the chart.
function drawGraph(p) {
  const c = p.canvas;
  const dpr = devicePixelRatio || 1;
  const w = c.clientWidth, h = c.clientHeight;
  if (!w || !h) return;
  if (c.width !== Math.round(w * dpr)) { c.width = Math.round(w * dpr); c.height = Math.round(h * dpr); }
  const g = c.getContext('2d');
  g.setTransform(dpr, 0, 0, dpr, 0, 0);
  g.clearRect(0, 0, w, h);
  const css = getComputedStyle(document.documentElement);
  const line = css.getPropertyValue('--series-1').trim();
  const ink2 = css.getPropertyValue('--text-secondary').trim();
  const grid = css.getPropertyValue('--border').trim();
  const surface = css.getPropertyValue('--surface-1').trim();
  const pts = p.series || [];
  const top = 18, bottom = h - 16, left = 0, right = w - 6;
  const max = niceMax(Math.max(1e6, ...pts.map((q) => q.v)) * 1.1);
  g.font = '11px system-ui, sans-serif';
  g.fillStyle = ink2;
  g.strokeStyle = grid;
  g.lineWidth = 1;
  g.beginPath(); g.moveTo(left, top + 0.5); g.lineTo(right, top + 0.5); g.stroke();
  g.beginPath(); g.moveTo(left, bottom + 0.5); g.lineTo(right, bottom + 0.5); g.stroke();
  g.fillText(fmtSpeed(max), left, top - 5);
  g.textAlign = 'right';
  g.fillText('now', right, h - 3);
  g.textAlign = 'left';
  g.fillText('1 min ago', left, h - 3);
  if (pts.length < 2) return;
  const now = performance.now();
  const X = (t) => right - ((now - t) / 60000) * (right - left);
  const Y = (v) => bottom - (v / max) * (bottom - top);
  g.beginPath();
  pts.forEach((q, i) => (i ? g.lineTo(X(q.t), Y(q.v)) : g.moveTo(X(q.t), Y(q.v))));
  g.lineTo(X(pts[pts.length - 1].t), bottom);
  g.lineTo(X(pts[0].t), bottom);
  g.closePath();
  g.globalAlpha = 0.1;
  g.fillStyle = line;
  g.fill();
  g.globalAlpha = 1;
  g.beginPath();
  pts.forEach((q, i) => (i ? g.lineTo(X(q.t), Y(q.v)) : g.moveTo(X(q.t), Y(q.v))));
  g.strokeStyle = line;
  g.lineWidth = 2;
  g.lineJoin = 'round';
  g.lineCap = 'round';
  g.stroke();
  const dot = (q) => {
    g.beginPath(); g.arc(X(q.t), Y(q.v), 4, 0, 2 * Math.PI);
    g.fillStyle = line; g.fill();
    g.lineWidth = 2; g.strokeStyle = surface; g.stroke();
  };
  dot(pts[pts.length - 1]);
  if (p.hoverX != null) {
    let best = pts[0];
    for (const q of pts) if (Math.abs(X(q.t) - p.hoverX) < Math.abs(X(best.t) - p.hoverX)) best = q;
    g.strokeStyle = ink2; g.lineWidth = 1;
    g.beginPath(); g.moveTo(X(best.t) + 0.5, top); g.lineTo(X(best.t) + 0.5, bottom); g.stroke();
    dot(best);
    p.tip.hidden = false;
    p.tip.textContent = fmtSpeed(best.v) + ' · ' + Math.round((now - best.t) / 1000) + ' s ago';
    p.tip.style.left = Math.min(w - p.tip.offsetWidth, Math.max(0, X(best.t) - p.tip.offsetWidth / 2)) + 'px';
  } else {
    p.tip.hidden = true;
  }
}

function niceMax(v) {
  const e = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * e >= v) return m * e;
  return 10 * e;
}

function historyPanel(list) {
  return el('div', { class: 'panel' }, el('ul', { class: 'history' }, list.map((x) => {
    const ok = x.state === 'done';
    const what = ok
      ? (x.out ? 'Sent ' : 'Received ') + plural(x.files.length + x.moreFiles, 'file') + (x.out ? ' to ' : ' from ') + x.peer +
        ' · ' + fmtBytes(x.total) + ' in ' + fmtDur(x.elapsedMs / 1000) + ' · all verified'
      : (x.out ? 'Sending to ' : 'Receiving from ') + x.peer + ': ' + (x.error || x.state);
    const extra = [];
    if (x.failed) extra.push(el('span', { class: 'err', text: plural(x.failed, 'file') + ' failed the check' }));
    if (ok && !x.out) extra.push(el('button', { class: 'btn small ghost', text: 'Open folder', onclick: () => api('/api/open-folder') }));
    if (x.discardable) extra.push(el('button', { class: 'btn small', text: 'Discard partial files', onclick: () => api('/api/discard', { id: x.id }) }));
    if (!ok && x.out && x.state !== 'declined' && S.staged.length) extra.push(el('span', { class: 'muted', text: 'Swipe again to resume' }));
    if (!ok && !x.out && x.discardable) extra.push(el('span', { class: 'muted', text: 'or resend to resume' }));
    return el('li', {},
      el('span', { class: 'mark ' + (ok ? 'ok' : 'bad') }, icon(ok ? 'check' : 'cross')),
      el('span', { class: 'what', text: what }), ...extra);
  })));
}

// ---------- questions: number check and incoming offers ----------

let shownPrompt = null;
let promptTimer = null;

function renderPrompts() {
  const p = S.prompts[0];
  if ((p && p.id) === (shownPrompt && shownPrompt.id)) return;
  shownPrompt = p || null;
  clearInterval(promptTimer);
  const box = $('dialogs');
  if (!p) { box.replaceChildren(); return; }
  const answer = (ok) => { api('/api/answer', { id: p.id, ok }); box.replaceChildren(); };
  const expires = el('p', { class: 'expires' });
  const end = Date.now() + p.expiresIn;
  const tick = () => { expires.textContent = 'Closes in ' + fmtDur((end - Date.now()) / 1000) + ' if unanswered'; };
  tick();
  promptTimer = setInterval(tick, 1000);
  let sheet;
  if (p.kind === 'number') {
    sheet = el('div', { class: 'sheet', role: 'alertdialog', 'aria-labelledby': 'dlg-t', 'aria-describedby': 'dlg-d', tabindex: '-1' },
      el('h2', { id: 'dlg-t', text: p.from ? p.peer + ' wants to pair' : 'Check the number' }),
      el('p', { id: 'dlg-d', class: 'muted', text: p.from
        ? 'A computer at ' + p.from + ' calling itself "' + p.peer + '" asked to pair with you. Only continue if someone next to you just did that, and their screen shows exactly this number. Otherwise choose "Doesn\'t match".'
        : 'Make sure ' + p.peer + ' shows exactly this number. If it doesn\'t, someone may be in the middle: choose "Doesn\'t match".' }),
      el('p', { class: 'number', text: p.number }),
      expires,
      el('div', { class: 'actions' },
        el('button', { class: 'btn', text: 'Doesn\'t match', onclick: () => answer(false) }),
        el('button', { class: 'btn primary', text: 'Numbers match', onclick: () => answer(true) })));
  } else {
    const n = p.items.length;
    sheet = el('div', { class: 'sheet' + (reducedMotion.matches ? '' : ' dropin'), role: 'alertdialog', 'aria-labelledby': 'dlg-t', tabindex: '-1' },
      el('h2', { id: 'dlg-t', text: p.peer + ' wants to send you' }),
      el('p', { class: 'muted', text: plural(p.files, 'file') + ' · ' + fmtBytes(p.size) +
        (p.needed < p.size ? ' (resuming: ' + fmtBytes(p.needed) + ' still to come)' : '') }),
      el('ul', { class: 'offer-items' }, p.items.slice(0, 8).map((name, i) => {
        const li = el('li', {}, icon(n === 1 && p.files === 1 ? 'file' : 'folder'), el('span', { text: name }));
        li.style.animationDelay = (0.25 + i * 0.06) + 's';
        return li;
      }), n > 8 ? el('li', { class: 'muted', text: '…and ' + (n - 8) + ' more' }) : null),
      el('p', { class: 'muted small-print', text: 'Saving to ' + S.me.dir }),
      expires,
      el('div', { class: 'actions' },
        el('button', { class: 'btn', text: 'Decline', onclick: () => answer(false) }),
        el('button', { class: 'btn primary', text: 'Accept', onclick: () => answer(true) })));
  }
  box.replaceChildren(el('div', { class: 'scrim' }, sheet));
  sheet.focus();
}

// ---------- the pairing sheet ----------

const pairDlg = $('pair-dialog');
let qrFor = null, qrN = 0;
function renderPairSheet() {
  if (!pairDlg.open) return;
  $('my-code').textContent = S.me.code.slice(0, 3) + ' ' + S.me.code.slice(3);
  $('my-link').value = S.me.link;
  $('my-addrs').textContent = S.me.addrs.join(', ');
  if (qrFor !== S.me.link) { qrFor = S.me.link; $('qr').src = '/api/qr.png?n=' + (++qrN); }
}
function openPair() { if (!S) return; pairDlg.showModal(); renderPairSheet(); }
$('pair-open').addEventListener('click', openPair);
$('pair-open-2').addEventListener('click', openPair);
$('copy-link').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText($('my-link').value); toast('ok', 'Link copied'); }
  catch { $('my-link').select(); }
});
$('go-link').addEventListener('click', async () => {
  if ((await api('/api/pair-link', { link: $('in-link').value })).ok) { $('in-link').value = ''; pairDlg.close(); }
});
$('go-code').addEventListener('click', async () => {
  const r = await api('/api/pair-manual', { addr: $('in-addr').value.trim(), code: $('in-code').value.replace(/\s/g, '') });
  if (r.ok) { $('in-code').value = ''; pairDlg.close(); }
});

// ---------- theme ----------

const themes = ['system', 'light', 'dark'];
function applyTheme(t) {
  if (t === 'system') delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = t;
  $('theme').title = 'Theme: ' + (t === 'system' ? 'follow the system' : t);
  if (panel) drawGraph(panel);
}
let theme = localStorage.getItem('cipher-theme') || 'system';
applyTheme(theme);
$('theme').addEventListener('click', () => {
  theme = themes[(themes.indexOf(theme) + 1) % themes.length];
  localStorage.setItem('cipher-theme', theme);
  applyTheme(theme);
});

addEventListener('resize', () => { if (panel) drawGraph(panel); });
connect();
