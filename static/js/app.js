/**
 * IamDNS Dashboard — app.js
 * Real-time UI logic: SocketIO, Chart.js, tab routing,
 * radar animation, stats updater, DNS rules CRUD, toast system.
 */

'use strict';

// ═══════════════════════════════════════════════════════════════
// 1. GLOBALS & SOCKET
// ═══════════════════════════════════════════════════════════════
const socket = io({ transports: ['websocket', 'polling'] });
window.socket = socket; // Export for external modules (topology.js, striker.js)

let engineRunning   = false;
let logPaused       = false;
let termLineCount   = 0;
let dnsRules        = {};     // { domain: ip }
let scanHosts       = [];
let domainHitCounts = {};     // { domain: n }
let activityChart   = null;
let sparkArpChart   = null;
let sparkSpoofChart = null;
let radarAnimId     = null;
let radarAngle      = 0;

// Rolling 60-point history for sparklines / activity chart
const MAX_HISTORY   = 60;
const arpHistory    = Array(MAX_HISTORY).fill(0);
const spoofHistory  = Array(MAX_HISTORY).fill(0);
let   prevArpSent   = 0;
let   prevSpoofed   = 0;

// ═══════════════════════════════════════════════════════════════
// 2. DOM ELEMENT REFERENCES
// ═══════════════════════════════════════════════════════════════
const $ = id => document.getElementById(id);

const els = {
  get statusPill()      { return $('engine-status-pill'); },
  get statusDot()       { return $('status-dot'); },
  get statusLabel()     { return $('status-label'); },
  get statArp()         { return $('stat-arp'); },
  get statIntercepted() { return $('stat-intercepted'); },
  get statSpoofed()     { return $('stat-spoofed'); },
  get statForwarded()   { return $('stat-forwarded'); },
  get statUptime()      { return $('stat-uptime'); },
  get domainList()      { return $('domain-list'); },
  get eventFeed()       { return $('event-feed'); },
  get cfgTarget()       { return $('cfg-target'); },
  get gateway()         { return $('cfg-gateway'); },
  get cfgIface()        { return $('cfg-iface'); },
  get cfgArpInterval()  { return $('cfg-arp-interval'); },
  get cfgRulesCount()   { return $('cfg-rules-count'); },
  get terminalBody()    { return $('terminal-body'); },
  get termStatus()      { return $('term-status'); },
  get termLineCount()   { return $('term-line-count'); },
  get domainsCount()    { return $('domains-count'); },
  get hostsCount()      { return $('hosts-count'); },
  get demoBadge()       { return $('demo-badge'); },
  get emergencyStop()   { return $('emergency-stop'); },
  get btnLaunch()       { return $('btn-launch'); },
  get btnStop()         { return $('btn-stop'); },
  get rulesBadge()      { return $('rules-total-badge'); },
};

// ═══════════════════════════════════════════════════════════════
// 3. CLOCK
// ═══════════════════════════════════════════════════════════════
function updateClock() {
  const now = new Date();
  const ts = now.toLocaleTimeString('en-GB', { hour12: false });
  const el = $('topbar-time');
  if (el) el.textContent = ts;
}
setInterval(updateClock, 1000);
updateClock();

// ═══════════════════════════════════════════════════════════════
// 4. TAB ROUTING
// ═══════════════════════════════════════════════════════════════
const TAB_LABELS = {
  dashboard: 'Dashboard',
  config:    'Configuration',
  rules:     'DNS Rules',
  scanner:   'Network Scanner',
  topology:  'Tactical Map',
  striker:   'Striker Lab',
  terminal:  'Packet Log',
};

function openTab(name) {
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));

  const panel = $(`tab-${name}`);
  const navEl = $(`nav-${name}`);
  if (panel) panel.classList.add('active');
  if (navEl) navEl.classList.add('active');

  const bc = $('breadcrumb-current');
  if (bc) bc.textContent = TAB_LABELS[name] || name;

  // Lazy init on first visit
  if (name === 'scanner' && !radarAnimId) initRadar();
  if (name === 'dashboard' && !activityChart) initCharts();
}

window.openTab = openTab; // expose for inline HTML usage

function initListeners() {
  document.querySelectorAll('.nav-item').forEach(item => {
    item.addEventListener('click', e => {
      e.preventDefault();
      openTab(item.dataset.tab);
    });
  });

  // Sidebar toggle
  const toggle = $('sidebar-toggle');
  if (toggle) {
    toggle.addEventListener('click', () => {
      document.body.classList.toggle('sidebar-collapsed');
    });
  }
}

// ═══════════════════════════════════════════════════════════════
// 5. CHART.JS CHARTS
// ═══════════════════════════════════════════════════════════════
function chartDefaults() {
  Chart.defaults.color = '#7a9abf';
  Chart.defaults.font.family = "'JetBrains Mono', monospace";
}

function initCharts() {
  chartDefaults();

  // ── Activity chart ──────────────────────────────────────────
  const actCtx = $('activity-chart').getContext('2d');
  const labels = Array.from({ length: MAX_HISTORY }, (_, i) => i);

  const gradient = actCtx.createLinearGradient(0, 0, 0, 160);
  gradient.addColorStop(0,   'rgba(0,212,255,0.35)');
  gradient.addColorStop(1,   'rgba(0,212,255,0)');

  const rGradient = actCtx.createLinearGradient(0, 0, 0, 160);
  rGradient.addColorStop(0,  'rgba(255,59,92,0.35)');
  rGradient.addColorStop(1,  'rgba(255,59,92,0)');

  activityChart = new Chart(actCtx, {
    type: 'line',
    data: {
      labels,
      datasets: [
        {
          label: 'ARP/s',
          data: [...arpHistory],
          borderColor: '#00d4ff',
          backgroundColor: gradient,
          borderWidth: 1.5,
          pointRadius: 0,
          tension: 0.4,
          fill: true,
        },
        {
          label: 'Spoofed/s',
          data: [...spoofHistory],
          borderColor: '#ff3b5c',
          backgroundColor: rGradient,
          borderWidth: 1.5,
          pointRadius: 0,
          tension: 0.4,
          fill: true,
        },
      ],
    },
    options: {
      animation: { duration: 200 },
      responsive: true,
      maintainAspectRatio: false,
      interaction: { mode: 'index', intersect: false },
      plugins: {
        legend: {
          position: 'top',
          labels: { boxWidth: 10, padding: 14, font: { size: 10 } },
        },
        tooltip: {
          backgroundColor: '#111b2e',
          borderColor: '#1e3050',
          borderWidth: 1,
          padding: 10,
          titleFont: { size: 10 },
          bodyFont: { size: 10 },
        },
      },
      scales: {
        x: { display: false },
        y: {
          min: 0,
          grid: { color: 'rgba(30,48,80,0.5)' },
          ticks: { stepSize: 1, font: { size: 9 } },
        },
      },
    },
  });

  // ── Sparkline: ARP ──────────────────────────────────────────
  const sparkArpCtx = $('spark-arp');
  if (sparkArpCtx) {
    sparkArpChart = new Chart(sparkArpCtx.getContext('2d'), {
      type: 'line',
      data: {
        labels: arpHistory.map((_, i) => i),
        datasets: [{ data: [...arpHistory], borderColor: '#00d4ff', borderWidth: 1.5,
          pointRadius: 0, tension: 0.4, fill: false }],
      },
      options: { animation: { duration: 150 }, responsive: false, plugins: { legend: { display: false } },
        scales: { x: { display: false }, y: { display: false, min: 0 } } },
    });
  }

  // ── Sparkline: Spoofed ──────────────────────────────────────
  const sparkSpCtx = $('spark-spoofed');
  if (sparkSpCtx) {
    sparkSpoofChart = new Chart(sparkSpCtx.getContext('2d'), {
      type: 'line',
      data: {
        labels: spoofHistory.map((_, i) => i),
        datasets: [{ data: [...spoofHistory], borderColor: '#ff3b5c', borderWidth: 1.5,
          pointRadius: 0, tension: 0.4, fill: false }],
      },
      options: { animation: { duration: 150 }, responsive: false, plugins: { legend: { display: false } },
        scales: { x: { display: false }, y: { display: false, min: 0 } } },
    });
  }
}

function pushChartData(arpDelta, spoofDelta) {
  arpHistory.shift();   arpHistory.push(arpDelta);
  spoofHistory.shift(); spoofHistory.push(spoofDelta);

  if (activityChart) {
    activityChart.data.datasets[0].data = [...arpHistory];
    activityChart.data.datasets[1].data = [...spoofHistory];
    activityChart.update('quiet');
  }
  if (sparkArpChart) {
    sparkArpChart.data.datasets[0].data = [...arpHistory];
    sparkArpChart.update('quiet');
  }
  if (sparkSpoofChart) {
    sparkSpoofChart.data.datasets[0].data = [...spoofHistory];
    sparkSpoofChart.update('quiet');
  }
}

// ═══════════════════════════════════════════════════════════════
// 6. RADAR CANVAS
// ═══════════════════════════════════════════════════════════════
function initRadar() {
  const canvas = $('radar-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const cx = canvas.width / 2, cy = canvas.height / 2;
  const r  = cx - 4;

  function drawRadar() {
    ctx.clearRect(0, 0, canvas.width, canvas.height);

    // Background rings
    ctx.strokeStyle = 'rgba(0,212,255,0.12)';
    ctx.lineWidth = 1;
    for (let i = 1; i <= 4; i++) {
      ctx.beginPath();
      ctx.arc(cx, cy, r * (i / 4), 0, Math.PI * 2);
      ctx.stroke();
    }
    // Crosshairs
    ctx.strokeStyle = 'rgba(0,212,255,0.1)';
    ctx.beginPath(); ctx.moveTo(cx, cy - r); ctx.lineTo(cx, cy + r); ctx.stroke();
    ctx.beginPath(); ctx.moveTo(cx - r, cy); ctx.lineTo(cx + r, cy); ctx.stroke();
    ctx.beginPath(); ctx.moveTo(cx - r * 0.7, cy - r * 0.7); ctx.lineTo(cx + r * 0.7, cy + r * 0.7); ctx.stroke();
    ctx.beginPath(); ctx.moveTo(cx + r * 0.7, cy - r * 0.7); ctx.lineTo(cx - r * 0.7, cy + r * 0.7); ctx.stroke();

    // Sweep gradient
    const sweep = ctx.createConicalGradient
      ? ctx.createConicalGradient(cx, cy, radarAngle)
      : null;

    // Fallback: draw sweep arc
    const sweepEnd = radarAngle;
    const sweepLen = Math.PI * 0.6;
    const grad = ctx.createLinearGradient(
      cx + Math.cos(sweepEnd - sweepLen) * r,
      cy + Math.sin(sweepEnd - sweepLen) * r,
      cx + Math.cos(sweepEnd) * r,
      cy + Math.sin(sweepEnd) * r
    );
    grad.addColorStop(0, 'rgba(0,212,255,0)');
    grad.addColorStop(1, 'rgba(0,212,255,0.35)');

    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.arc(cx, cy, r, sweepEnd - sweepLen, sweepEnd);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();

    // Sweep arm
    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.lineTo(cx + Math.cos(radarAngle) * r, cy + Math.sin(radarAngle) * r);
    ctx.strokeStyle = 'rgba(0,212,255,0.9)';
    ctx.lineWidth = 1.5;
    ctx.shadowBlur = 10;
    ctx.shadowColor = '#00d4ff';
    ctx.stroke();
    ctx.shadowBlur = 0;

    radarAngle += 0.025;
    if (radarAngle > Math.PI * 2) radarAngle -= Math.PI * 2;

    radarAnimId = requestAnimationFrame(drawRadar);
  }
  drawRadar();
}

function renderBlips(hosts) {
  const blipContainer = $('radar-blips');
  if (!blipContainer) return;
  blipContainer.innerHTML = '';
  const cx = 50, cy = 50; // percentage center
  hosts.forEach((host, i) => {
    const angle = (i / hosts.length) * Math.PI * 2;
    const dist  = 0.2 + Math.random() * 0.65;
    const x = cx + dist * 45 * Math.cos(angle);
    const y = cy + dist * 45 * Math.sin(angle);
    const blip = document.createElement('div');
    blip.className = 'radar-blip';
    blip.style.left = `${x}%`;
    blip.style.top  = `${y}%`;
    blip.title = `${host.ip}\n${host.mac}`;
    blipContainer.appendChild(blip);
  });
}

// ═══════════════════════════════════════════════════════════════
// 7. STATS UPDATER
// ═══════════════════════════════════════════════════════════════
function formatUptime(secs) {
  if (secs < 60)   return `${Math.round(secs)}s`;
  if (secs < 3600) return `${Math.floor(secs/60)}m ${Math.round(secs%60)}s`;
  return `${Math.floor(secs/3600)}h ${Math.floor((secs%3600)/60)}m`;
}

function applyStats(stats) {
  if (els.statArp)         els.statArp.textContent         = stats.arp_sent         || 0;
  if (els.statIntercepted) els.statIntercepted.textContent = stats.dns_intercepted || 0;
  if (els.statSpoofed)     els.statSpoofed.textContent     = stats.dns_spoofed     || 0;
  if (els.statForwarded)   els.statForwarded.textContent   = stats.dns_forwarded   || 0;
  if (els.statUptime)      els.statUptime.textContent      = stats.elapsed_s       ? stats.elapsed_s + 's' : '0s';
  
  if (els.domainsCount)    els.domainsCount.textContent    = stats.top_domains ? Object.keys(stats.top_domains).length : 0;

  // Deltas for chart
  const arpDelta   = Math.max(0, (stats.arp_sent    ?? 0) - prevArpSent);
  const spoofDelta = Math.max(0, (stats.dns_spoofed ?? 0) - prevSpoofed);
  prevArpSent = stats.arp_sent    ?? 0;
  prevSpoofed = stats.dns_spoofed ?? 0;

  if (activityChart) pushChartData(arpDelta, spoofDelta);

  // Top domains
  if (snap.top_domains) {
    domainHitCounts = { ...domainHitCounts, ...snap.top_domains };
    renderDomainList(snap.top_domains);
  }
}

function renderDomainList(domains) {
  if (!els.domainList) return;
  const entries = Object.entries(domains).sort((a, b) => b[1] - a[1]);
  if (entries.length === 0) {
    els.domainList.innerHTML = '<div class="empty-state">No data yet</div>';
    els.domainsCount.textContent = '0';
    return;
  }
  const maxVal = entries[0][1];
  els.domainsCount.textContent = entries.length;
  els.domainList.innerHTML = entries.map(([domain, count]) => `
    <div class="domain-entry">
      <span class="domain-entry-name">${escHtml(domain)}</span>
      <div class="domain-entry-bar-wrap">
        <div class="domain-entry-bar" style="width:${Math.round((count/maxVal)*100)}%"></div>
      </div>
      <span class="domain-entry-count">${count}</span>
    </div>
  `).join('');
}

// ═══════════════════════════════════════════════════════════════
// 8. ENGINE STATUS UI
// ═══════════════════════════════════════════════════════════════
function setEngineRunning(running, config) {
  engineRunning = running;

  if (els.statusPill) {
    if (running) {
      els.statusPill.classList.remove('status-pill--idle');
      els.statusPill.classList.add('status-pill--active');
      if (els.statusLabel) els.statusLabel.textContent = 'Engine Active';
    } else {
      els.statusPill.classList.remove('status-pill--active');
      els.statusPill.classList.add('status-pill--idle');
      if (els.statusLabel) els.statusLabel.textContent = 'Engine Idle';
    }
  }

  if (els.emergencyStop) els.emergencyStop.style.display = running ? 'flex' : 'none';
  if (els.btnLaunch)     els.btnLaunch.style.display     = running ? 'none' : 'flex';
  if (els.btnStop)       els.btnStop.style.display       = running ? 'flex' : 'none';

  if (config) {
    if (els.cfgTarget)      els.cfgTarget.textContent      = config.target         || '—';
    if (els.gateway)        els.gateway.textContent        = config.gateway        || '—'; // fixed ref
    if (els.cfgIface)       els.cfgIface.textContent       = config.iface          || '—';
    if (els.cfgArpInterval) els.cfgArpInterval.textContent = config.arp_interval ? `${config.arp_interval}s` : '—';
    if (els.cfgRulesCount) {
      const ruleCount = config.dns_rules ? Object.keys(config.dns_rules).length : 0;
      els.cfgRulesCount.textContent = ruleCount;
    }
  }

  const tStat = $('term-status');
  if (tStat) tStat.textContent = running ? 'LIVE' : 'IDLE';
}

// ═══════════════════════════════════════════════════════════════
// 9. TERMINAL / LOG
// ═══════════════════════════════════════════════════════════════
const LEVEL_CLASS = {
  INFO:  'term-info',
  WARN:  'term-warn',
  ERROR: 'term-warn',
  DEBUG: 'term-debug',
  OK:    'term-ok',
};

function appendTermLine(entry) {
  if (logPaused) return;
  const cls = LEVEL_CLASS[entry.level] || 'term-info';
  const line = document.createElement('div');
  line.className = `term-line ${cls}`;
  line.innerHTML = `<span class="term-ts">${escHtml(entry.ts)}</span><span class="term-msg"> ${escHtml(entry.msg)}</span>`;
  els.terminalBody.appendChild(line);

  // Keep max 1000 lines
  while (els.terminalBody.children.length > 1000) {
    els.terminalBody.removeChild(els.terminalBody.firstChild);
  }

  termLineCount++;
  els.termLineCount.textContent = `${termLineCount} lines`;
  els.terminalBody.scrollTop = els.terminalBody.scrollHeight;
}

$('btn-clear-log').addEventListener('click', () => {
  els.terminalBody.innerHTML = '';
  termLineCount = 0;
  els.termLineCount.textContent = '0 lines';
});

$('btn-pause-log').addEventListener('click', () => {
  logPaused = !logPaused;
  $('btn-pause-log').title = logPaused ? 'Resume' : 'Pause';
  $('btn-pause-log').style.borderColor = logPaused ? 'var(--yellow)' : '';
  $('btn-pause-log').style.color = logPaused ? 'var(--yellow)' : '';
});

$('btn-scroll-btm').addEventListener('click', () => {
  els.terminalBody.scrollTop = els.terminalBody.scrollHeight;
});

// ═══════════════════════════════════════════════════════════════
// 10. DNS EVENT FEED
// ═══════════════════════════════════════════════════════════════
function appendDnsEvent(ev) {
  const feed = els.eventFeed;
  const isSpoof = ev.type === 'SPOOF';
  const entry = document.createElement('div');
  entry.className = `event-entry ${isSpoof ? 'spoof' : 'forward'}`;
  entry.innerHTML = `
    <span class="ev-ts">${escHtml(ev.ts)}</span>
    <span class="ev-type-badge ${isSpoof ? 'badge-spoof' : 'badge-forward'}">${escHtml(ev.type)}</span>
    <span class="ev-domain" title="${escHtml(ev.domain)}">${escHtml(ev.domain)}</span>
    <span class="ev-src">${escHtml(ev.src || '')}</span>
    <span class="ev-dest">${escHtml(ev.dest || '')}</span>
  `;
  feed.prepend(entry); // newest at top
  while (feed.children.length > 100) feed.removeChild(feed.lastChild);
}

$('clear-events').addEventListener('click', () => { els.eventFeed.innerHTML = ''; });

// ═══════════════════════════════════════════════════════════════
// 11. SOCKETIO EVENT HANDLERS
// ═══════════════════════════════════════════════════════════════
socket.on('connect', () => {
  appendTermLine({ ts: now(), level: 'OK', msg: 'WebSocket connected to IamDNS server.' });
});

socket.on('disconnect', () => {
  appendTermLine({ ts: now(), level: 'WARN', msg: 'WebSocket disconnected.' });
});

socket.on('initial_state', data => {
  if (!activityChart) initCharts();

  setEngineRunning(data.running, data);
  if (data.stats) applyStats(data.stats);
  if (data.dns_rules) {
    dnsRules = data.dns_rules;
    renderRulesTable();
  }
  // Replay logs
  if (data.logs) data.logs.forEach(e => appendTermLine(e));
  // Replay events
  if (data.events) data.events.slice().reverse().forEach(e => appendDnsEvent(e));
  // Scan results
  if (data.scan_results && data.scan_results.length) {
    scanHosts = data.scan_results;
    renderScanResults(scanHosts);
    renderBlips(scanHosts);
  }
});

socket.on('stats_update', snap => {
  applyStats(snap);
});

socket.on('log_entry', entry => {
  appendTermLine(entry);
});

socket.on('dns_event', ev => {
  appendDnsEvent(ev);
  // Mirror to terminal with colour
  const isSpoof = ev.type === 'SPOOF';
  appendTermLine({
    ts: ev.ts,
    level: isSpoof ? 'WARN' : 'INFO',
    msg: `[${ev.type}] ${ev.domain} → ${ev.dest || 'upstream'} (from ${ev.src || '?'})`,
  });
});

socket.on('rules_updated', rules => {
  dnsRules = rules;
  renderRulesTable();
  toast('DNS rules updated', 'info');
});

socket.on('scan_results', hosts => {
  scanHosts = hosts;
  renderScanResults(hosts);
  renderBlips(hosts);
});

// ═══════════════════════════════════════════════════════════════
// 12. API + BUTTON HANDLERS
// ═══════════════════════════════════════════════════════════════

// ── Fetch interface list ─────────────────────────────────────
async function loadInterfaces() {
  try {
    const res = await fetch('/api/interfaces');
    const data = await res.json();
    ['cfg-iface-select', 'scan-iface-select'].forEach(id => {
      const sel = $(id);
      if (!sel) return;
      sel.innerHTML = data.interfaces.map(iface_info => {
        const name = typeof iface_info === 'string' ? iface_info : iface_info.name;
        const ip   = typeof iface_info === 'object' ? ` (${iface_info.ip})` : '';
        return `<option value="${escHtml(name)}">${escHtml(name)}${escHtml(ip)}</option>`;
      }).join('');
    });
  } catch (e) { console.warn('Could not load interfaces:', e); }
}
loadInterfaces();

// ── Auto-detect gateway ──────────────────────────────────────
$('btn-detect-gw').addEventListener('click', async () => {
  const iface = $('cfg-iface-select').value;
  try {
    const res = await fetch(`/api/gateway?iface=${encodeURIComponent(iface)}`);
    const data = await res.json();
    if (data.gateway) {
      $('cfg-gateway-ip').value = data.gateway;
      toast(`Auto-detected gateway: ${data.gateway}`, 'success');
    } else {
      toast('Could not auto-detect gateway', 'error');
    }
  } catch (e) { toast('Gateway detection failed', 'error'); }
});

// ── Start engine ─────────────────────────────────────────────
$('btn-start-engine').addEventListener('click', async () => {
  const iface   = $('cfg-iface-select').value;
  const target  = $('cfg-target-ip').value.trim();
  const gateway = $('cfg-gateway-ip').value.trim();
  const arpInt  = parseFloat($('cfg-arp-interval-input').value) || 2.0;
  const pcap    = $('cfg-pcap').value.trim();
  const verbose = $('cfg-verbose').checked;
  const raw     = $('cfg-spoof-inline').value.trim();
  const spoof   = raw ? raw.split('\n').map(l => l.trim()).filter(Boolean) : [];

  if (!iface)  { toast('Select an interface', 'error'); return; }
  if (!target) { toast('Enter a target IP', 'error'); return; }

  const btn = $('btn-start-engine');
  btn.disabled = true;
  btn.textContent = 'Launching…';

  try {
    const res = await fetch('/api/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ iface, target, gateway, arp_interval: arpInt, pcap, verbose, spoof }),
    });
    const data = await res.json();
    if (data.ok) {
      setEngineRunning(true, { iface, target, gateway, arp_interval: arpInt, dns_rules: dnsRules });
      toast('Engine launched ✓', 'success');
      openTab('dashboard');
      if (data.demo) els.demoBadge.style.display = 'flex';
    } else {
      toast(`Launch failed: ${data.error}`, 'error');
    }
  } catch (e) { toast(`Network error: ${e}`, 'error'); }
  finally { btn.disabled = false; btn.innerHTML = '<svg viewBox="0 0 16 16" fill="currentColor" width="16"><polygon points="4,2 14,8 4,14"/></svg> Launch Engine'; }
});

// ── Stop engine ──────────────────────────────────────────────
async function stopEngine() {
  try {
    await fetch('/api/stop', { method: 'POST' });
    setEngineRunning(false, null);
    els.demoBadge?.style && (els.demoBadge.style.display = 'none');
    toast('Engine stopped — ARP tables restored', 'success');
  } catch (e) { toast(`Stop error: ${e}`, 'error'); }
}

$('btn-stop').addEventListener('click', stopEngine);
$('emergency-stop').addEventListener('click', () => {
  showModal(
    '⬛ EMERGENCY STOP',
    'This will immediately halt ARP poisoning and restore the target\'s ARP table. Continue?',
    [
      { label: 'Cancel', cls: 'btn-ghost', action: closeModal },
      { label: 'STOP ENGINE', cls: 'btn-danger', action: () => { closeModal(); stopEngine(); } },
    ]
  );
});

// ── Reset config form ────────────────────────────────────────
$('btn-reset-cfg').addEventListener('click', () => {
  $('cfg-target-ip').value      = '';
  $('cfg-gateway-ip').value     = '';
  $('cfg-pcap').value           = '';
  $('cfg-spoof-inline').value   = '';
  $('cfg-verbose').checked      = false;
  $('cfg-arp-interval-input').value = '2.0';
  toast('Configuration reset', 'info');
});

// Dashboard configure link
$('btn-launch') && $('btn-launch').addEventListener('click', () => openTab('config'));

// ═══════════════════════════════════════════════════════════════
// 13. DNS RULES MANAGEMENT
// ═══════════════════════════════════════════════════════════════
function renderRulesTable() {
  const tbody = $('rules-tbody');
  if (!tbody) return;

  const entries = Object.entries(dnsRules);
  if (els.rulesBadge) {
    els.rulesBadge.textContent = `${entries.length} rule${entries.length !== 1 ? 's' : ''}`;
  }

  if (entries.length === 0) {
    tbody.innerHTML = `<tr class="empty-row" id="rules-empty-row">
      <td colspan="4"><div class="empty-state">No DNS rules configured</div></td>
    </tr>`;
    return;
  }

  tbody.innerHTML = entries.map(([domain, ip]) => {
    const hits = domainHitCounts[domain] || 0;
    return `<tr id="rule-row-${escHtml(domain)}">
      <td class="td-domain">${escHtml(domain)}</td>
      <td class="td-ip" id="td-ip-${escHtml(domain)}">${escHtml(ip)}</td>
      <td class="td-hits">${hits || '—'}</td>
      <td class="td-actions">
        <button class="edit-rule-btn" data-domain="${escHtml(domain)}">Edit</button>
        <button class="delete-rule-btn" data-domain="${escHtml(domain)}">Delete</button>
      </td>
    </tr>`;
  }).join('');

  tbody.querySelectorAll('.delete-rule-btn').forEach(btn => {
    btn.addEventListener('click', () => deleteRule(btn.dataset.domain));
  });

  tbody.querySelectorAll('.edit-rule-btn').forEach(btn => {
    btn.addEventListener('click', () => toggleEditRule(btn, btn.dataset.domain));
  });
}

function toggleEditRule(btn, domain) {
  const tdIp = $(`td-ip-${domain}`);
  const isEditing = btn.textContent === 'Save';

  if (!isEditing) {
    // Switch to edit mode
    const currentIp = tdIp.textContent;
    tdIp.innerHTML = `<input type="text" class="edit-ip-input" value="${escHtml(currentIp)}" style="width: 100%; border: none; background: rgba(0,0,0,0.3); color: var(--text); padding: 2px 5px; border-radius: 4px; outline: 1px solid var(--blue-dim);">`;
    btn.textContent = 'Save';
    btn.classList.add('btn-primary');
    tdIp.querySelector('input').focus();
  } else {
    // Save the new IP
    const newIp = tdIp.querySelector('input').value.trim();
    if (!newIp) { toast('IP cannot be empty', 'error'); return; }
    
    saveEditedRule(domain, newIp, btn);
  }
}

async function saveEditedRule(domain, ip, btn) {
  try {
    const res = await fetch('/api/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain, ip }),
    });
    const data = await res.json();
    if (data.ok) {
      dnsRules[domain] = ip;
      renderRulesTable(); // Re-render to clean up
      toast(`Rule updated: ${domain} → ${ip}`, 'success');
    } else {
      toast(`Error: ${data.error}`, 'error');
    }
  } catch (e) { toast(`Network error: ${e}`, 'error'); }
}

// Add rule form toggle
$('btn-add-rule-open').addEventListener('click', () => {
  $('add-rule-form').style.display = 'block';
  $('new-rule-domain').focus();
});
$('btn-add-rule-cancel').addEventListener('click', () => {
  $('add-rule-form').style.display = 'none';
  $('new-rule-domain').value = '';
  $('new-rule-ip').value = '';
});

$('btn-add-rule-confirm').addEventListener('click', async () => {
  const domain = $('new-rule-domain').value.trim().toLowerCase();
  const ip     = $('new-rule-ip').value.trim();
  if (!domain || !ip) { toast('Fill in both domain and IP', 'error'); return; }

  try {
    const res = await fetch('/api/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain, ip }),
    });
    const data = await res.json();
    if (data.ok) {
      dnsRules = data.rules;
      renderRulesTable();
      $('add-rule-form').style.display = 'none';
      $('new-rule-domain').value = '';
      $('new-rule-ip').value = '';
      toast(`Rule added: ${domain} → ${ip}`, 'success');
    } else {
      toast(`Error: ${data.error}`, 'error');
    }
  } catch (e) { toast(`Network error: ${e}`, 'error'); }
});

async function deleteRule(domain) {
  try {
    const res = await fetch(`/api/rules/${encodeURIComponent(domain)}`, { method: 'DELETE' });
    const data = await res.json();
    if (data.ok) {
      delete dnsRules[domain];
      renderRulesTable();
      toast(`Rule removed: ${domain}`, 'info');
    } else {
      toast(`Error: ${data.error}`, 'error');
    }
  } catch (e) { toast(`Network error: ${e}`, 'error'); }
}

// File import
$('btn-import-rules').addEventListener('click', () => $('rules-file-input').click());
$('rules-file-input').addEventListener('change', async e => {
  const file = e.target.files[0];
  if (!file) return;
  const text = await file.text();
  const lines = text.split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'));
  try {
    const res = await fetch('/api/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rules: lines }),
    });
    const data = await res.json();
    if (data.ok) {
      dnsRules = data.rules;
      renderRulesTable();
      toast(`Imported ${lines.length} rule(s) from ${file.name}`, 'success');
    } else {
      toast(`Import error: ${data.error}`, 'error');
    }
  } catch (err) { toast(`Import failed: ${err}`, 'error'); }
  e.target.value = '';
});

// ═══════════════════════════════════════════════════════════════
// 14. NETWORK SCANNER
// ═══════════════════════════════════════════════════════════════
$('btn-run-scan').addEventListener('click', async () => {
  const iface = $('scan-iface-select').value;
  const cidr  = $('scan-cidr').value.trim();
  const btn   = $('btn-run-scan');

  btn.disabled = true;
  btn.classList.add('scanning-pulse');
  btn.textContent = 'Scanning…';
  $('scan-tbody').innerHTML = '<tr><td colspan="4"><div class="empty-state scanning-pulse">ARP sweep in progress…</div></td></tr>';
  $('hosts-count').textContent = '…';

  try {
    const res = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ iface, cidr: cidr || undefined }),
    });
    const data = await res.json();
    if (data.hosts) {
      scanHosts = data.hosts;
      renderScanResults(data.hosts);
      renderBlips(data.hosts);
      toast(`Found ${data.hosts.length} hosts`, 'success');
    } else {
      toast(`Scan error: ${data.error}`, 'error');
      $('scan-tbody').innerHTML = '<tr><td colspan="4"><div class="empty-state">Scan failed</div></td></tr>';
    }
  } catch (e) { toast(`Network error: ${e}`, 'error'); }
  finally {
    btn.disabled = false;
    btn.classList.remove('scanning-pulse');
    btn.innerHTML = `<svg viewBox="0 0 16 16" fill="currentColor" width="14"><circle cx="8" cy="8" r="5" stroke="currentColor" stroke-width="1.5" fill="none"/><circle cx="8" cy="8" r="1.5"/><line x1="8" y1="1" x2="8" y2="3" stroke="currentColor" stroke-width="1.5"/><line x1="8" y1="13" x2="8" y2="15" stroke="currentColor" stroke-width="1.5"/><line x1="1" y1="8" x2="3" y2="8" stroke="currentColor" stroke-width="1.5"/><line x1="13" y1="8" x2="15" y2="8" stroke="currentColor" stroke-width="1.5"/></svg> Run ARP Scan`;
  }
});

// OUI vendor hint (partial lookup from first 3 octets)
const OUI_HINTS = {
  '00:50:56': 'VMware', '00:0c:29': 'VMware', '08:00:27': 'VirtualBox',
  '52:54:00': 'QEMU',   'b8:27:eb': 'RPi Foundation', 'dc:a6:32': 'RPi Foundation',
  '00:1a:11': 'Google', 'a4:c3:f0': 'Google',
  'f4:f5:d8': 'Apple',  '3c:15:c2': 'Apple', '00:1b:63': 'Apple',
  '00:25:00': 'Apple',  '88:e9:fe': 'Apple',
  'e4:a7:c5': 'Intel',  '94:65:9c': 'Intel',
  'fc:01:7c': 'Cisco',  '00:1e:bd': 'Cisco',
};

function vendorHint(mac) {
  if (!mac) return '—';
  const prefix = mac.toLowerCase().slice(0, 8);
  return OUI_HINTS[prefix] || '—';
}

function renderScanResults(hosts) {
  $('hosts-count').textContent = hosts.length;
  const tbody = $('scan-tbody');
  if (!tbody) return;
  if (hosts.length === 0) {
    tbody.innerHTML = '<tr><td colspan="4"><div class="empty-state">No hosts discovered</div></td></tr>';
    return;
  }
  tbody.innerHTML = hosts.map(h => `
    <tr>
      <td class="host-ip">${escHtml(h.ip)}</td>
      <td class="host-mac">${escHtml(h.mac)}</td>
      <td class="host-vendor">${escHtml(vendorHint(h.mac))}</td>
      <td>
        <button class="set-target-btn" data-ip="${escHtml(h.ip)}">Set as Target →</button>
      </td>
    </tr>
  `).join('');

  tbody.querySelectorAll('.set-target-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      $('cfg-target-ip').value = btn.dataset.ip;
      openTab('config');
      toast(`Target set to ${btn.dataset.ip}`, 'info');
    });
  });
}

// ═══════════════════════════════════════════════════════════════
// 15. TOAST SYSTEM
// ═══════════════════════════════════════════════════════════════
const TOAST_ICONS = { success: '✓', error: '✗', info: 'ℹ' };

function toast(message, type = 'info', duration = 3500) {
  const container = $('toast-container');
  const el = document.createElement('div');
  el.className = `toast toast-${type}`;
  el.innerHTML = `<span class="toast-icon">${TOAST_ICONS[type] || 'ℹ'}</span><span>${escHtml(message)}</span>`;
  container.appendChild(el);

  setTimeout(() => {
    el.classList.add('toast-exit');
    el.addEventListener('animationend', () => el.remove());
  }, duration);
}

// ═══════════════════════════════════════════════════════════════
// 16. MODAL SYSTEM
// ═══════════════════════════════════════════════════════════════
function showModal(title, body, buttons = []) {
  $('modal-header').textContent = title;
  $('modal-body').textContent   = body;
  $('modal-footer').innerHTML = buttons.map((b, i) =>
    `<button class="btn ${b.cls}" id="modal-btn-${i}">${escHtml(b.label)}</button>`
  ).join('');
  buttons.forEach((b, i) => {
    $(`modal-btn-${i}`).addEventListener('click', b.action);
  });
  $('modal-overlay').style.display = 'flex';
}

function closeModal() {
  $('modal-overlay').style.display = 'none';
}

$('modal-overlay').addEventListener('click', e => {
  if (e.target === $('modal-overlay')) closeModal();
});

// ═══════════════════════════════════════════════════════════════
// 17. UTILITIES
// ═══════════════════════════════════════════════════════════════
function escHtml(str) {
  if (str == null) return '';
  return String(str)
    .replace(/&/g,  '&amp;')
    .replace(/</g,  '&lt;')
    .replace(/>/g,  '&gt;')
    .replace(/"/g,  '&quot;')
    .replace(/'/g,  '&#39;');
}

function now() {
  return new Date().toLocaleTimeString('en-GB', { hour12: false });
}

// ═══════════════════════════════════════════════════════════════
// 18. INIT
// ═══════════════════════════════════════════════════════════════
document.addEventListener('DOMContentLoaded', () => {
  initListeners();
  
  // Default to dashboard tab
  openTab('dashboard');
  
  // Lazy-init chart on first render
  if (!activityChart) initCharts();
  
  // Load initial server status
  fetch('/api/status')
    .then(r => r.json())
    .then(data => {
      setEngineRunning(data.running, data.config || {});
      if (data.stats) applyStats(data.stats);
      if (data.dns_rules) { dnsRules = data.dns_rules; renderRulesTable(); }
      if (data.scan_results) { scanHosts = data.scan_results; renderScanResults(scanHosts); }
      if (data.demo && els.demoBadge) els.demoBadge.style.display = 'flex';
    })
    .catch(e => console.warn('Initial status fetch failed:', e));
});
