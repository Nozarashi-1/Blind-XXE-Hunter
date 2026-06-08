// Blind XXE Hunter — dashboard logic
const TOKEN = new URLSearchParams(location.search).get('token') || '';
const q = s => (TOKEN ? `${s}${s.includes('?') ? '&' : '?'}token=${TOKEN}` : s);

let lastTopId = 0;
let allHits = [];
let selType = 'basic-dtd';
let pollTimer = null;
let PTYPES = {};

// ── tabs ──
document.querySelectorAll('.tab').forEach(t => {
  t.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(x => x.classList.remove('active'));
    document.querySelectorAll('.panel').forEach(x => x.classList.remove('active'));
    t.classList.add('active');
    document.getElementById('panel-' + t.dataset.tab).classList.add('active');
  });
});

// ── config / payload types ──
async function loadConfig() {
  try {
    const r = await fetch(q('/api/config'));
    const c = await r.json();
    document.getElementById('domain-text').textContent = c.callback_host || c.callback_domain || 'localhost';
    if (!c.dns_enabled) {
      document.getElementById('status-text').textContent = 'HTTP-ONLY MODE';
    }
    PTYPES = c.payload_types || {};
    renderPtypes(PTYPES);
    const wsel = document.getElementById('wrapper');
    wsel.innerHTML = Object.keys(c.wrappers || { none: '' })
      .map(w => `<option value="${w}">${w}</option>`).join('');
  } catch (e) { /* server may not be up yet */ }
}

const OFFICE_PARTS = {
  docx: ['word/document.xml', '[Content_Types].xml'],
  xlsx: ['xl/workbook.xml', 'xl/worksheets/sheet1.xml', '[Content_Types].xml']
};

function syncForgeUI() {
  const isOffice = PTYPES[selType] && PTYPES[selType].office;
  const oo = document.getElementById('office-opts');
  oo.style.display = isOffice ? 'block' : 'none';
  if (isOffice) {
    const parts = OFFICE_PARTS[selType] || [];
    document.getElementById('office-part').innerHTML =
      parts.map(p => `<option value="${p}">${p}</option>`).join('');
    const wsel = document.getElementById('wrapper');
    if (wsel.value === 'none' && wsel.querySelector('[value="php-base64"]'))
      wsel.value = 'php-base64';
    document.getElementById('btn-gen').innerHTML = '\u2b73 BUILD & DOWNLOAD';
  } else {
    document.getElementById('btn-gen').innerHTML = '\u26a1 FORGE PAYLOAD';
  }
}

function renderPtypes(types) {
  const wrap = document.getElementById('ptypes');
  wrap.innerHTML = Object.entries(types).map(([k, v]) =>
    `<div class="ptype ${k === selType ? 'sel' : ''}" data-type="${k}">
       <b>${v.label}</b><span>${v.desc}</span>
     </div>`).join('');
  wrap.querySelectorAll('.ptype').forEach(el => {
    el.addEventListener('click', () => {
      wrap.querySelectorAll('.ptype').forEach(x => x.classList.remove('sel'));
      el.classList.add('sel');
      selType = el.dataset.type;
      syncForgeUI();
    });
  });
  syncForgeUI();
}

// ── stats ──
async function loadStats() {
  try {
    const r = await fetch(q('/api/stats'));
    const s = await r.json();
    document.getElementById('s-total').textContent = s.total;
    document.getElementById('s-dns').textContent = s.dns;
    document.getElementById('s-http').textContent = s.http;
    document.getElementById('s-dtd').textContent = s.dtd;
    document.getElementById('s-probes').textContent = s.probes;
  } catch (e) {}
}

// ── feed ──
function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

async function loadHits() {
  try {
    const r = await fetch(q('/api/hits'));
    allHits = await r.json();
    renderFeed();
    loadStats();
  } catch (e) {}
}

function renderFeed() {
  const f = (document.getElementById('filter').value || '').toLowerCase();
  const rows = allHits.filter(h =>
    !f || JSON.stringify(h).toLowerCase().includes(f));
  const body = document.getElementById('feed-body');
  const empty = document.getElementById('empty');

  if (!rows.length) {
    body.innerHTML = '';
    empty.style.display = 'block';
    return;
  }
  empty.style.display = 'none';
  body.innerHTML = rows.map(h => {
    const isNew = h.id > lastTopId;
    return `<tr class="${isNew ? 'row-new' : ''}">
      <td style="color:var(--txt-dim);white-space:nowrap">${esc(h.iso.split(' ')[1] || h.iso)}</td>
      <td><span class="proto ${h.proto}">${h.proto}</span></td>
      <td class="mono-cell">${esc(h.source_ip)}</td>
      <td class="mono-cell">${esc(h.probe_id || '—')}</td>
      <td style="color:var(--txt-dim)">${esc(h.query_name || '')}</td>
      <td class="exfil-cell">${esc(h.exfil || '—')}</td>
      <td><button class="btn micro" data-id="${h.id}">VIEW</button></td>
    </tr>`;
  }).join('');

  if (rows.length) lastTopId = Math.max(...allHits.map(h => h.id));
  body.querySelectorAll('button[data-id]').forEach(b =>
    b.addEventListener('click', () => showDetail(b.dataset.id)));
}

async function showDetail(id) {
  try {
    const r = await fetch(q(`/api/hit/${id}`));
    const h = await r.json();
    const hdr = h.meta && h.meta.headers
      ? '\n\n── headers ──\n' + Object.entries(h.meta.headers)
          .map(([k, v]) => `${k}: ${v}`).join('\n')
      : '';
    document.getElementById('drawer-body').textContent = h.raw + hdr;
    document.getElementById('drawer').classList.add('open');
  } catch (e) {}
}
document.getElementById('drawer-close').addEventListener('click',
  () => document.getElementById('drawer').classList.remove('open'));
document.getElementById('drawer').addEventListener('click', e => {
  if (e.target.id === 'drawer') e.currentTarget.classList.remove('open');
});

// ── toolbar ──
document.getElementById('filter').addEventListener('input', renderFeed);
document.getElementById('btn-refresh').addEventListener('click', loadHits);
document.getElementById('btn-clear').addEventListener('click', async () => {
  if (!confirm('Purge all stored callbacks?')) return;
  await fetch(q('/api/clear'), { method: 'POST' });
  lastTopId = 0;
  loadHits();
});
document.getElementById('autopoll').addEventListener('change', e => {
  if (e.target.checked) startPoll(); else stopPoll();
});

function startPoll() { stopPoll(); pollTimer = setInterval(loadHits, 2500); }
function stopPoll() { if (pollTimer) clearInterval(pollTimer); pollTimer = null; }

// ── payload forge ──
document.getElementById('btn-gen').addEventListener('click', async () => {
  const probe = document.getElementById('probe-id').value || 'probe-001';
  const wrapper = document.getElementById('wrapper').value || 'none';
  const tfile = document.getElementById('target-file').value || '/etc/passwd';

  // ── office vectors: build a binary doc + download ──
  if (PTYPES[selType] && PTYPES[selType].office) {
    const body = {
      format: selType, probe_id: probe, target_file: tfile,
      wrapper: wrapper, part: document.getElementById('office-part').value
    };
    try {
      // 1. preview (registers the probe + shows embedded XML)
      const pr = await fetch(q('/api/office'), {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...body, preview: true })
      });
      const g = await pr.json();
      document.getElementById('out-payload').textContent = g.embedded;
      document.getElementById('gen-note').textContent = '// ' + (g.note || '');
      document.getElementById('dtd-head').style.display = 'flex';
      document.getElementById('out-dtd').style.display = 'block';
      document.getElementById('out-dtd').textContent = g.dtd;
      const tip = document.getElementById('dtd-tip');
      tip.style.display = 'block';
      tip.textContent = `Catcher auto-serves this DTD at /${probe}.dtd. ` +
        `Downloading ${g.filename} (${g.size} bytes)…`;
      // 2. trigger the actual file download
      const fr = await fetch(q('/api/office'), {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      });
      const blob = await fr.blob();
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = g.filename;
      a.click();
      URL.revokeObjectURL(a.href);
    } catch (e) {
      document.getElementById('out-payload').textContent = '// error: ' + e;
    }
    return;
  }

  // ── text vectors ──
  const body = {
    type: selType, probe_id: probe, target_file: tfile, wrapper: wrapper,
    ssrf_url: document.getElementById('ssrf-url').value
  };
  try {
    const r = await fetch(q('/api/payload'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    const g = await r.json();
    document.getElementById('out-payload').textContent = g.payload;
    document.getElementById('gen-note').textContent = '// ' + (g.note || '');
    const dtdHead = document.getElementById('dtd-head');
    const dtdOut = document.getElementById('out-dtd');
    const dtdTip = document.getElementById('dtd-tip');
    if (g.dtd) {
      dtdHead.style.display = 'flex';
      dtdOut.style.display = 'block';
      dtdOut.textContent = g.dtd;
      dtdTip.style.display = 'block';
      dtdTip.textContent =
        `The catcher serves this automatically at /${probe}.dtd — ` +
        `you usually don't need to host it manually.`;
    } else {
      dtdHead.style.display = 'none';
      dtdOut.style.display = 'none';
      dtdTip.style.display = 'none';
    }
  } catch (e) {
    document.getElementById('out-payload').textContent = '// error: ' + e;
  }
});

// ── copy buttons ──
document.querySelectorAll('[data-copy]').forEach(b => {
  b.addEventListener('click', () => {
    const txt = document.getElementById(b.dataset.copy).textContent;
    navigator.clipboard.writeText(txt).catch(() => {});
    const old = b.textContent; b.textContent = 'COPIED';
    setTimeout(() => b.textContent = old, 1200);
  });
});

// ── boot ──
loadConfig();
loadHits();
startPoll();
