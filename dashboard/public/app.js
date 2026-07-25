/* ==========================================================================
   WUFW Dashboard — app.js
   Alpine.js stores + WebSocket + ECharts integration.
   Zero dependencies except vendor libs (echarts, alpine).
   ========================================================================== */

/* ---------------------------------------------------------------------------
   UTILITY HELPERS
   --------------------------------------------------------------------------- */
function esc(s) {
  if (s == null) return '';
  const d = document.createElement('div');
  d.textContent = String(s);
  return d.innerHTML;
}

function fmtTime(iso) {
  if (!iso) return '';
  try {
    const d = new Date(iso);
    return d.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch { return iso; }
}

function fmtDate(iso) {
  if (!iso) return '';
  try {
    const d = new Date(iso);
    return d.toLocaleDateString('pt-BR') + ' ' + d.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
  } catch { return iso; }
}

function ago(sec) {
  if (sec == null) return '';
  if (sec < 60) return sec + 's';
  if (sec < 3600) return Math.floor(sec / 60) + 'm';
  if (sec < 86400) return Math.floor(sec / 3600) + 'h';
  return Math.floor(sec / 86400) + 'd';
}

function normalizeHistoryPayload(json) {
  if (!json) return { buckets: [], topSources: [], topPorts: [] };
  // API may wrap as {data:{...}} or return the object/array directly.
  const payload = json.data || json;
  if (Array.isArray(payload)) {
    return { buckets: payload, topSources: [], topPorts: [] };
  }
  return {
    buckets: payload.buckets || [],
    topSources: payload.topSources || [],
    topPorts: payload.topPorts || []
  };
}

function parseRuntimeFilter(text) {
  if (!text) return {};
  const f = {};
  const lc = text.toLowerCase();
  if (/\bdrops?\b/.test(lc)) f.action = 'drop';
  if (/\ballows?\b/.test(lc)) f.action = 'allow';
  const portM = lc.match(/\bport\s+([\d,]+)/);
  if (portM) f.port = portM[1];
  const nportM = lc.match(/\bnot[_-]?port\s+([\d,]+)/);
  if (nportM) f.notPort = nportM[1];
  const protoM = lc.match(/\bproto(?:col)?\s+(\w+)/);
  if (protoM) f.proto = protoM[1];
  const fromM = lc.match(/\bfrom\s+([\d./a-f:]+)/);
  if (fromM) f.from = fromM[1];
  const toM = lc.match(/\bto\s+([\d./a-f:]+)/);
  if (toM) f.to = toM[1];
  return f;
}

function matchFilter(row, f) {
  if (!f || Object.keys(f).length === 0) return true;
  if (f.action === 'drop' && (row.dropped ?? row.drop ?? 0) === 0) return false;
  if (f.action === 'allow' && (row.allowed ?? row.allow ?? 0) === 0) return false;
  if (f.port) {
    const ports = f.port.split(',');
    const rp = String(row.port || row.dstPort || '');
    if (!ports.includes(rp)) return false;
  }
  if (f.notPort) {
    const nports = f.notPort.split(',');
    const rp = String(row.port || row.dstPort || '');
    if (nports.includes(rp)) return false;
  }
  if (f.proto) {
    // O servidor entrega proto em maiúsculas ('TCP'); o filtro pode vir de um
    // clique na linha (maiúsculo) ou digitado (minúsculo).
    const rp = String(row.proto || row.protocol || '').toLowerCase();
    if (rp !== String(f.proto).toLowerCase()) return false;
  }
  if (f.from) {
    const rs = String(row.src || row.from || row.key || '');
    if (!rs.includes(f.from)) return false;
  }
  if (f.to) {
    const rd = String(row.dst || row.to || '');
    if (!rd.includes(f.to)) return false;
  }
  return true;
}

/* ---------------------------------------------------------------------------
   DIÁLOGOS — FOCO
   drawer e modal declaram aria-modal="true" mas nunca moviam o foco nem
   isolavam o fundo: com leitor de tela ou só teclado, o Tab continuava
   percorrendo a página atrás do diálogo.
   --------------------------------------------------------------------------- */
const FOCUSABLE_SELECTOR = [
  'a[href]', 'button:not([disabled])', 'input:not([disabled])',
  'select:not([disabled])', 'textarea:not([disabled])', '[tabindex]:not([tabindex="-1"])'
].join(', ');

function setShellInert(on) {
  for (const el of document.querySelectorAll('.header, .context-bar, .panel-grid, .footer, .banner')) {
    if (on) el.setAttribute('inert', ''); else el.removeAttribute('inert');
  }
}

function trapFocus(container) {
  if (!container) return null;
  const previous = document.activeElement;
  const visible = () => Array.from(container.querySelectorAll(FOCUSABLE_SELECTOR))
    .filter(el => el.offsetWidth > 0 || el.offsetHeight > 0 || el === document.activeElement);
  const onKey = (e) => {
    if (e.key !== 'Tab') return;
    const items = visible();
    if (items.length === 0) { e.preventDefault(); container.focus(); return; }
    const first = items[0], last = items[items.length - 1];
    if (e.shiftKey && (document.activeElement === first || !container.contains(document.activeElement))) {
      e.preventDefault(); last.focus();
    } else if (!e.shiftKey && (document.activeElement === last || !container.contains(document.activeElement))) {
      e.preventDefault(); first.focus();
    }
  };
  document.addEventListener('keydown', onKey, true);
  // focus() em elemento ainda oculto é no-op silencioso: espera o x-show
  // aplicar antes de mover o foco, em vez de depender da ordem do tick.
  const focusFirst = (tries = 0) => {
    if (container.offsetHeight === 0 && tries < 20) {
      requestAnimationFrame(() => focusFirst(tries + 1));
      return;
    }
    const items = visible();
    (items[0] || container).focus();
  };
  requestAnimationFrame(() => focusFirst());
  return () => {
    document.removeEventListener('keydown', onKey, true);
    // A linha que abriu o drawer pode ter sumido no re-render de 2s. Sem um
    // destino alternativo o foco cai no body e o usuário de teclado recomeça
    // do topo da página.
    if (previous && document.contains(previous) && typeof previous.focus === 'function') {
      previous.focus();
      return;
    }
    const fallback = document.querySelector('#panel-traffic .tab-active') ||
      document.querySelector('#panel-traffic') || document.body;
    if (fallback && typeof fallback.focus === 'function') fallback.focus();
  };
}

function mdInline(text) {
  if (!text) return '';
  let s = esc(text);
  s = s.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
  s = s.replace(/`([^`]+)`/g, '<code>$1</code>');
  s = s.replace(/\n/g, '<br>');
  return s;
}

/* ---------------------------------------------------------------------------
   ECHARTS THEME
   --------------------------------------------------------------------------- */
function echartsTheme() {
  const cs2 = getComputedStyle(document.documentElement);
  return {
    backgroundColor: 'transparent',
    textStyle: { color: cs2.getPropertyValue('--text-secondary').trim() || '#94a3b8' },
    title: { textStyle: { color: cs2.getPropertyValue('--text-primary').trim() || '#f1f5f9' } },
    tooltip: {
      backgroundColor: cs2.getPropertyValue('--bg-secondary').trim() || '#1e293b',
      borderColor: cs2.getPropertyValue('--border').trim() || '#334155',
      textStyle: { color: cs2.getPropertyValue('--text-primary').trim() || '#f1f5f9', fontSize: 12 }
    },
    legend: { textStyle: { color: cs2.getPropertyValue('--text-secondary').trim() || '#94a3b8' } },
    xAxis: { axisLine: { lineStyle: { color: cs2.getPropertyValue('--border').trim() || '#334155' } } },
    yAxis: { axisLine: { lineStyle: { color: cs2.getPropertyValue('--border').trim() || '#334155' } },
             splitLine: { lineStyle: { color: cs2.getPropertyValue('--border').trim() || '#334155', type: 'dashed' } } }
  };
}

function makeChart(el) {
  if (!el || !window.echarts) return null;
  const c = echarts.init(el, null, { renderer: 'canvas' });
  c.setOption({ backgroundColor: 'transparent' });
  const ro = new ResizeObserver(() => c.resize());
  ro.observe(el);
  return c;
}

// Um gráfico sem dados novos mantinha os dados ANTIGOS desenhados: a tabela
// dizia "nenhum evento na janela" e logo abaixo o gráfico exibia tráfego que
// não existia mais. Em ferramenta de firewall isso é informação falsa.
function clearChart(chart) {
  if (chart && typeof chart.clear === 'function') { try { chart.clear(); } catch {} }
}

/* ---------------------------------------------------------------------------
   ALPINE STORES
   --------------------------------------------------------------------------- */
document.addEventListener('alpine:init', () => {
  Alpine.store('ws', { connected: false, elevated: null, reconnectIn: 0 });
  Alpine.store('traffic', {
    summary: null, alerts: [], blindSpots: [], context: '',
    mode: 'flows', selected: -1, detail: null, detailInfo: null,
    detailOpen: false,
    paused: false, dropsOnly: false, allowsOnly: false, showNoise: false,
    window: 60, filterInput: null, capHit: false,
    sparkline: [], lost: 0, logAccessible: true
  });
  Alpine.store('status', {
    active: false, defaults: {}, logging: '', drift: null,
    rules: [], temporary: [], generation: 0
  });
  Alpine.store('advisor', { messages: [], loading: false, config: null });
  Alpine.store('history', { range: '24h', data: { buckets: [], topSources: [], topPorts: [] } });
  Alpine.store('globalFilter', {
    from: null, to: null, port: null, notPort: null,
    proto: null, direction: null, action: null, app: null,
    timeRange: null, label: null
  });
  // Erros de consulta por painel. Sem isto, uma falha de rede era engolida por
  // catch{} e o painel exibia o estado vazio — o usuário concluía que não havia
  // regras/logs/histórico quando na verdade a consulta falhou.
  Alpine.store('api', { errors: { rules: null, audit: null, history: null, advisor: null, logs: null } });
});

/* ---------------------------------------------------------------------------
   FETCH COM ERRO VISÍVEL
   --------------------------------------------------------------------------- */
async function apiGet(path, key) {
  const errors = Alpine.store('api').errors;
  try {
    const res = await fetch(path);
    if (!res.ok) throw new Error('HTTP ' + res.status + ' ' + res.statusText);
    const json = await res.json();
    errors[key] = null;
    return json;
  } catch (e) {
    errors[key] = e && e.message ? e.message : 'falha na consulta';
    return null;
  }
}

/* ---------------------------------------------------------------------------
   WEBSOCKET CONNECTION
   --------------------------------------------------------------------------- */
let wsSocket = null;
let wsReconnectDelay = 1000;
let wsPingInterval = null;
const WS_MAX_DELAY = 30000;
const WS_PING_MS = 30000;

function wsConnect() {
  if (wsSocket && wsSocket.readyState <= 1) return;
  const port = location.port || '8420';
  const url = 'ws://localhost:' + port + '/ws';
  try {
    wsSocket = new WebSocket(url);
  } catch (e) {
    wsScheduleReconnect();
    return;
  }

  wsSocket.onopen = () => {
    wsReconnectDelay = 1000;
    Alpine.store('ws').connected = true;
    Alpine.store('ws').reconnectIn = 0;
    // Subscribe
    wsSend({ type: 'subscribe', panels: ['traffic', 'alerts', 'state', 'advisor'] });
    // Ping
    clearInterval(wsPingInterval);
    wsPingInterval = setInterval(() => wsSend({ type: 'ping' }), WS_PING_MS);
  };

  wsSocket.onmessage = (ev) => {
    let msg;
    try { msg = JSON.parse(ev.data); } catch { return; }
    wsDispatch(msg);
  };

  wsSocket.onclose = () => {
    Alpine.store('ws').connected = false;
    clearInterval(wsPingInterval);
    wsScheduleReconnect();
  };

  wsSocket.onerror = () => {
    try { wsSocket.close(); } catch {}
  };
}

function wsSend(obj) {
  if (wsSocket && wsSocket.readyState === 1) {
    wsSocket.send(JSON.stringify(obj));
  }
}

function wsScheduleReconnect() {
  const delay = wsReconnectDelay;
  const store = Alpine.store('ws');
  store.reconnectIn = Math.round(delay / 1000);
  const tick = setInterval(() => {
    store.reconnectIn = Math.max(0, store.reconnectIn - 1);
  }, 1000);
  setTimeout(() => {
    clearInterval(tick);
    store.reconnectIn = 0;
    wsConnect();
  }, delay);
  wsReconnectDelay = Math.min(wsReconnectDelay * 2, WS_MAX_DELAY);
}

/* ---------------------------------------------------------------------------
   WS MESSAGE DISPATCH
   --------------------------------------------------------------------------- */
function wsDispatch(msg) {
  const t = Alpine.store('traffic');
  const s = Alpine.store('status');
  const a = Alpine.store('advisor');
  switch (msg.type) {
    case 'hello':
      if (msg.data) {
        Alpine.store('ws').elevated = !!msg.data.elevated;
        if (msg.data.window) t.window = msg.data.window;
      }
      break;

    case 'traffic':
      if (msg.data) {
        t.summary = msg.data;
        t.sparkline = msg.data.sparkline || [];
        t.lost = msg.data.lost || 0;
        if (msg.data.flowCount >= 50000) t.capHit = true;
      }
      break;

    case 'alert':
      if (msg.data) {
        const d = msg.data;
        const normalized = {
          id: d.id || [d.type || d.Type || d.kind || '', d.source || d.Source || '', d.text || d.Text || ''].join('|'),
          kind: (d.kind || d.type || d.Type || 'warning').toString().toLowerCase(),
          type: (d.type || d.Type || d.kind || '').toString().toLowerCase(),
          source: d.source || d.Source || '',
          text: d.text || d.Text || '',
          evidence: d.evidence ?? d.Evidence ?? null,
          severity: d.severity || d.Severity || 'warning',
          ttlSeconds: d.ttlSeconds ?? d.ttl ?? 120,
          receivedAt: Date.now()
        };
        // remaining é só exibição; ttlSeconds permanece o TTL original para a
        // expiração ser calculada uma única vez, a partir de receivedAt.
        normalized.remaining = normalized.ttlSeconds;
        const keyOf = (a) => a.id || [a.kind || '', a.source || '', a.text || ''].join('|');
        const key = keyOf(normalized);
        const existing = t.alerts.find(a => keyOf(a) === key);
        if (!existing) t.alerts.unshift(normalized);
        else Object.assign(existing, normalized);
        // Cap + expire
        const now = Date.now();
        t.alerts = t.alerts
          .filter(a => !a.ttlSeconds || !a.receivedAt || (now - a.receivedAt) < a.ttlSeconds * 1000)
          .slice(0, 50);
      }
      break;

    case 'state':
      if (msg.data) {
        s.active = !!(msg.data.active ?? msg.data.enabled);
        s.defaults = msg.data.defaults || {};
        s.logging = msg.data.logging || '';
        s.drift = msg.data.drift;
        s.generation = msg.data.generation || 0;
        s.temporary = msg.data.temporary || [];
        if (typeof msg.data.elevated === 'boolean') {
          Alpine.store('ws').elevated = msg.data.elevated;
        }
        if (typeof msg.data.logAccessible === 'boolean') {
          t.logAccessible = msg.data.logAccessible;
        }
      }
      break;

    case 'blindspots':
      t.blindSpots = msg.data || [];
      break;

    case 'context':
      t.context = msg.data || '';
      break;

    case 'elevation':
      Alpine.store('ws').elevated = !!(msg.data && msg.data.elevated);
      break;

    case 'events-lost':
      // Log inacessível / eventos perdidos — espelha no banner de blindspots
      {
        const m = (msg.data && (msg.data.message || msg.data.text)) || 'eventos de log perdidos ou inacessíveis';
        const lost = msg.data && msg.data.lost != null ? msg.data.lost : null;
        t.lost = lost != null ? lost : t.lost;
        const line = lost != null ? `${m} (lost=${lost})` : m;
        if (!Array.isArray(t.blindSpots)) t.blindSpots = [];
        if (!t.blindSpots.includes(line)) t.blindSpots = [line, ...t.blindSpots].slice(0, 10);
      }
      break;

    case 'detail-response':
      t.detailInfo = msg.data || null;
      break;

    case 'advisor-response':
      a.loading = false;
      if (msg.data) {
        a.messages.push({
          role: 'assistant',
          text: msg.data.text || '',
          commands: msg.data.commands || [],
          tables: msg.data.tables || [],
          severity: msg.data.severity || 'info',
          source: msg.data.source || 'expert'
        });
      }
      break;

    case 'pong':
    case 'subscribed':
      break;
  }
}

/* ---------------------------------------------------------------------------
   SEND VIEW STATE TO SERVER
   --------------------------------------------------------------------------- */
function sendViewState() {
  const t = Alpine.store('traffic');
  const gf = Alpine.store('globalFilter');
  let filter = t.filterInput || '';
  if (!filter && gf.action) {
    const parts = [];
    if (gf.action === 'drop') parts.push('drops');
    if (gf.action === 'allow') parts.push('allows');
    if (gf.port) parts.push('port', gf.port);
    if (gf.proto) parts.push('proto', gf.proto);
    if (gf.from) parts.push('from', gf.from);
    if (gf.to) parts.push('to', gf.to);
    filter = parts.join(' ');
  }
  wsSend({
    type: 'view',
    window: t.window,
    paused: t.paused,
    dropsOnly: t.dropsOnly,
    allowsOnly: t.allowsOnly,
    showNoise: t.showNoise,
    mode: t.mode,
    filter: filter || null
  });
}

/* ---------------------------------------------------------------------------
   MAIN APP COMPONENT
   --------------------------------------------------------------------------- */
function wufwApp() {
  return {
    browserSupported: typeof WebSocket !== 'undefined',
    loading: true,
    theme: localStorage.getItem('wufw-theme') || 'dark',
    showHelp: false,
    elevationDismissed: false,

    init() {
      document.documentElement.setAttribute('data-theme', this.theme);
      // Check prefers-color-scheme for initial theme
      if (!localStorage.getItem('wufw-theme')) {
        if (window.matchMedia('(prefers-color-scheme: light)').matches) {
          this.theme = 'light';
          document.documentElement.setAttribute('data-theme', 'light');
        }
      }
      if (!this.browserSupported) return;
      wsConnect();
      // O skeleton sai no primeiro dado OU quando a conexão falha — antes ele
      // só saía com tráfego, deixando quem não conseguia conectar preso no
      // esqueleto para sempre. Alpine.release é o encerramento correto do
      // efeito: chamar o runner de dentro dele é no-op (guarda de recursão).
      const stop = Alpine.effect(() => {
        const ready = Alpine.store('traffic').summary || Alpine.store('ws').reconnectIn > 0;
        if (!ready) return;
        this.loading = false;
        queueMicrotask(() => { try { Alpine.release(stop); } catch {} });
      });
      // Abertura/fechamento de diálogo move o foco e isola o fundo.
      this.$watch('showHelp', () => this.$nextTick(() => this.syncDialogFocus()));
      Alpine.effect(() => {
        void Alpine.store('traffic').detailOpen;
        this.$nextTick(() => this.syncDialogFocus());
      });
      // Fetch rules and audit on load
      this.fetchRules();
      this.fetchAudit();
      // Load history
      this.fetchHistory();
      // Load advisor config
      this.fetchAdvisorConfig();
      // Contagem regressiva dos alertas. Deriva de receivedAt em vez de
      // decrementar ttlSeconds: decrementar fazia o filtro de expiração do
      // wsDispatch comparar contra um TTL já reduzido e cortar os alertas na
      // metade do tempo configurado.
      setInterval(() => {
        const alerts = Alpine.store('traffic').alerts;
        const now = Date.now();
        for (let i = alerts.length - 1; i >= 0; i--) {
          const a = alerts[i];
          if (a.ttlSeconds == null || a.receivedAt == null) continue;
          const left = a.ttlSeconds - Math.floor((now - a.receivedAt) / 1000);
          if (left <= 0) { alerts.splice(i, 1); continue; }
          a.remaining = left;
        }
      }, 1000);
    },

    get filterChips() {
      const gf = Alpine.store('globalFilter');
      const chips = [];
      if (gf.from) chips.push('de ' + gf.from);
      if (gf.to) chips.push('para ' + gf.to);
      if (gf.port) chips.push('porta ' + gf.port);
      if (gf.proto) chips.push('proto ' + gf.proto);
      if (gf.action === 'drop') chips.push('só drops');
      if (gf.action === 'allow') chips.push('só allows');
      return chips;
    },

    removeFilter(idx) {
      // A ordem precisa espelhar filterChips: from, to, port, proto, action.
      const gf = Alpine.store('globalFilter');
      const keys = ['from', 'to', 'port', 'proto'];
      let ci = 0;
      for (const k of keys) {
        if (gf[k]) {
          if (ci === idx) { gf[k] = null; this.updateFilterLabel(); sendViewState(); return; }
          ci++;
        }
      }
      if (ci === idx && gf.action) { gf.action = null; }
      this.updateFilterLabel();
      sendViewState();
    },

    clearAllFilters() {
      const gf = Alpine.store('globalFilter');
      gf.from = gf.to = gf.port = gf.notPort = gf.proto = gf.direction = gf.action = gf.app = gf.timeRange = gf.label = null;
      Alpine.store('traffic').filterInput = null;
      sendViewState();
    },

    updateFilterLabel() {
      const gf = Alpine.store('globalFilter');
      const parts = [];
      if (gf.from) parts.push('de:' + gf.from);
      if (gf.to) parts.push('para:' + gf.to);
      if (gf.port) parts.push('porta:' + gf.port);
      if (gf.proto) parts.push('proto:' + gf.proto);
      if (gf.action) parts.push(gf.action === 'drop' ? 'só drops' : 'só allows');
      gf.label = parts.length > 0 ? parts.join(' · ') : null;
    },

    toggleTheme() {
      this.theme = this.theme === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', this.theme);
      localStorage.setItem('wufw-theme', this.theme);
    },

    dismissElevation() {
      this.elevationDismissed = true;
    },

    /* --- diálogos --------------------------------------------------------- */
    _focusRelease: null,

    syncDialogFocus() {
      const anyOpen = Alpine.store('traffic').detailOpen || this.showHelp;
      if (this._focusRelease) { this._focusRelease(); this._focusRelease = null; }
      setShellInert(anyOpen);
      if (!anyOpen) return;
      const el = this.showHelp ? document.querySelector('.modal') : document.querySelector('.drawer');
      this._focusRelease = trapFocus(el);
    },

    openHelp() { this.showHelp = true; },
    closeHelp() { this.showHelp = false; },
    closeDetail() { Alpine.store('traffic').detailOpen = false; },

    handleGlobalKey(e) {
      // Don't capture if in input
      if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA') return;
      const t = Alpine.store('traffic');
      // Com um diálogo aberto, só Esc responde: antes 'd', 'p', '1'-'6' etc.
      // alteravam a visão por trás do modal, sem o usuário ver o efeito.
      if (this.showHelp || t.detailOpen) {
        if (e.key === 'Escape') {
          e.preventDefault();
          if (this.showHelp) { this.closeHelp(); } else { this.closeDetail(); }
        }
        return;
      }
      switch (e.key) {
        case 'Escape':
          break;
        case '1': case '2': case '3': case '4': case '5': case '6':
          e.preventDefault();
          const modes = ['flows', 'sources', 'destinations', 'ports', 'protocols', 'apps'];
          t.mode = modes[parseInt(e.key) - 1];
          sendViewState();
          break;
        case 'd':
          t.dropsOnly = !t.dropsOnly;
          t.allowsOnly = false;
          sendViewState();
          break;
        case 'a':
          t.allowsOnly = !t.allowsOnly;
          t.dropsOnly = false;
          sendViewState();
          break;
        case 'n':
          t.showNoise = !t.showNoise;
          sendViewState();
          break;
        case 'p':
          t.paused = !t.paused;
          sendViewState();
          break;
        case 'c':
          t.sparkline = [];
          break;
        case 'f':
          e.preventDefault();
          const fi = document.querySelector('.filter-input');
          if (fi) fi.focus();
          break;
        case '+': case '=':
          e.preventDefault();
          adjustWindowGlobal(1);
          break;
        case '-':
          e.preventDefault();
          adjustWindowGlobal(-1);
          break;
        case '?':
          this.openHelp();
          break;
      }
    },

    async fetchRules() {
      const json = await apiGet('/api/rules', 'rules');
      if (json === null) return;
      // The server returns a flat array, not wrapped in ok/data
      Alpine.store('status').rules = Array.isArray(json) ? json : (json.data?.rules || []);
    },

    async fetchAudit() {
      const json = await apiGet('/api/audit', 'audit');
      if (json === null) return;
      Alpine.store('advisor').auditData = (json && json.data) || json;
    },

    async fetchHistory() {
      const range = Alpine.store('history').range;
      const json = await apiGet('/api/history?range=' + range, 'history');
      if (json === null) return;
      Alpine.store('history').data = normalizeHistoryPayload(json);
    },

    async fetchAdvisorConfig() {
      const json = await apiGet('/api/advisor/config', 'advisor');
      if (json === null) return;
      Alpine.store('advisor').config = (json && json.data) || json;
    },

    retryFailed() {
      this.fetchRules();
      this.fetchAudit();
      this.fetchHistory();
      this.fetchAdvisorConfig();
    },

    filterThisFlow() {
      const d = Alpine.store('traffic').detail;
      if (!d) return;
      const gf = Alpine.store('globalFilter');
      if (d.src || d.key) gf.from = d.src || d.key;
      if (d.dst) gf.to = d.dst;
      if (d.port) gf.port = String(d.port);
      if (d.proto || d.protocol) gf.proto = d.proto || d.protocol;
      this.updateFilterLabel();
      Alpine.store('traffic').detailOpen = false;
      sendViewState();
    },

    explainThisFlow() {
      const d = Alpine.store('traffic').detail;
      if (!d) return;
      const msg = 'Por que o tráfego de ' + (d.src || d.key || '?') + ' para ' + (d.dst || '?') + ':' + (d.port || '?') + '/' + (d.proto || d.protocol || '?') + ' está sendo tratado assim?';
      const a = Alpine.store('advisor');
      a.messages.push({ role: 'user', text: msg });
      a.loading = true;
      if (Alpine.store('ws').connected) {
        wsSend({ type: 'advisor-request', message: msg });
      } else {
        fetch('/api/advisor/chat', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ message: msg })
        }).then(r => r.json()).then(json => {
          a.loading = false;
          const dd = json.data || json;
          a.messages.push({ role: 'assistant', text: dd.text || '', commands: dd.commands || [], tables: dd.tables || [], severity: dd.severity || 'info', source: dd.source || 'expert' });
        }).catch(() => { a.loading = false; });
      }
      Alpine.store('traffic').detailOpen = false;
    },

    historyForThisFlow() {
      Alpine.store('traffic').detailOpen = false;
      // Scroll to history panel and switch tab
      const el = document.getElementById('panel-history');
      if (el) el.scrollIntoView({ behavior: 'smooth' });
    },

    addressClassBadge(cls) { return addressClassBadge(cls); },
    formatDetailTime(info) { return formatDetailTime(info); },
    copyToClipboard(text) { copyToClipboard(text); }
  };
}

/* ---------------------------------------------------------------------------
   TRAFFIC PANEL COMPONENT
   --------------------------------------------------------------------------- */
function wufwTrafficPanel() {
  return {
    mode: 'flows',
    filterInput: '',
    sortCol: 'total',
    sortDir: 'desc',
    sparkChart: null,
    areaChart: null,
    treemapChart: null,
    donutChart: null,
    sankeyChart: null,

    init() {
      this.$watch('mode', () => {
        Alpine.store('traffic').mode = this.mode;
        sendViewState();
        this.$nextTick(() => this.renderCharts());
      });
      // Render charts on traffic data changes
      Alpine.effect(() => {
        const s = Alpine.store('traffic').summary;
        if (s) this.$nextTick(() => this.renderCharts());
      });
      // Init sparkline chart
      this.$nextTick(() => {
        this.sparkChart = makeChart(this.$refs.sparklineChart);
      });
    },

    get summary() { return Alpine.store('traffic').summary; },
    get etwActive() { return false; /* ETW not available from WS by default */ },
    get rate() { return this.summary?.rate ?? 0; },
    get dropRate() { return this.summary?.dropRate ?? 0; },
    get lastEventAge() { return this.summary?.lastEventAge ?? null; },

    get rows() {
      const s = this.summary;
      if (!s) return [];
      switch (this.mode) {
        case 'flows': return s.topFlows || [];
        case 'sources': return s.topSources || [];
        case 'destinations': return s.topDestinations || [];
        case 'ports': return s.topPorts || [];
        case 'protocols': return s.topProtocols || [];
        case 'apps': return s.topApps || [];
        default: return [];
      }
    },

    get filteredRows() {
      const gf = Alpine.store('globalFilter');
      const t = Alpine.store('traffic');
      let r = this.rows;
      // Runtime filter
      if (t.filterInput) {
        const f = parseRuntimeFilter(t.filterInput);
        r = r.filter(row => matchFilter(row, f));
      }
      // Global filter
      if (gf.action || gf.port || gf.proto || gf.from || gf.to) {
        r = r.filter(row => matchFilter(row, gf));
      }
      // Drops/allows only
      if (t.dropsOnly) r = r.filter(row => (row.dropped ?? row.drop ?? 0) > 0);
      if (t.allowsOnly) r = r.filter(row => (row.allowed ?? row.allow ?? 0) > 0);
      // Sort
      r = [...r].sort((a, b) => {
        const av = a[this.sortCol] ?? 0;
        const bv = b[this.sortCol] ?? 0;
        return this.sortDir === 'asc' ? av - bv : bv - av;
      });
      return r;
    },

    // Motivos reais da tela vazia. A dica era um texto fixo ("logging em 'low'")
    // que o painel repetia mesmo com logging em medium — conselho errado. O
    // servidor já calcula os pontos cegos; aqui só espelhamos a lógica da TUI.
    get emptyReasons() {
      const t = Alpine.store('traffic');
      const spots = Array.isArray(t.blindSpots) ? t.blindSpots : [];
      if (spots.length > 0) return spots.map(s => 'Possível causa: ' + s);
      const gf = Alpine.store('globalFilter');
      const filtered = t.filterInput || t.dropsOnly || t.allowsOnly ||
        gf.action || gf.port || gf.proto || gf.from || gf.to;
      if (filtered) return ['O filtro ativo pode estar restritivo demais.'];
      if (t.paused) return ['Coleta pausada — retome para voltar a receber eventos.'];
      return ['O log pode ter alguns segundos de atraso.'];
    },

    sortBy(col) {
      if (this.sortCol === col) {
        this.sortDir = this.sortDir === 'asc' ? 'desc' : 'asc';
      } else {
        this.sortCol = col;
        this.sortDir = 'desc';
      }
    },

    setMode(m) {
      this.mode = m;
    },

    togglePause() {
      const t = Alpine.store('traffic');
      t.paused = !t.paused;
      sendViewState();
    },

    adjustWindow(dir) {
      adjustWindowGlobal(dir);
    },

    applyFilter() {
      const t = Alpine.store('traffic');
      t.filterInput = this.filterInput;
      sendViewState();
    },

    sendView() {
      sendViewState();
    },

    selectRow(i) {
      Alpine.store('traffic').selected = i;
    },

    openDetail(row) {
      const t = Alpine.store('traffic');
      t.detail = row;
      // Preenche stats localmente; o servidor enriquece matched/listening/classes
      t.detailInfo = {
        total: row.total ?? 0,
        allowed: row.allowed ?? row.allow ?? 0,
        dropped: row.dropped ?? row.drop ?? 0,
        first: row.first || null,
        last: row.last || null,
        service: row.service || null,
        srcClass: row.class || null,
        dstClass: null,
        matched: null,
        listening: null,
        suggestedRule: null,
        ruleText: null,
        dns: null
      };
      Alpine.store('traffic').detailOpen = true;
      wsSend({ type: 'detail', row: {
        src: row.src || row.key || '',
        dst: row.dst || '',
        port: String(row.port || ''),
        proto: row.proto || row.protocol || '',
        dir: row.dir || '',
        srcPort: row.srcPort || row.srcport || '',
        app: row.app || row.application || '',
        action: row.action || '',
        total: row.total ?? 0,
        allowed: row.allowed ?? row.allow ?? 0,
        dropped: row.dropped ?? row.drop ?? 0,
        first: row.first || null,
        last: row.last || null,
        service: row.service || '',
        class: row.class || ''
      }});
    },

    rowClass(row) {
      const d = row.dropped ?? row.drop ?? 0;
      const a = row.allowed ?? row.allow ?? 0;
      if (d > 0 && a > 0) return 'row-mixed';
      if (d > 0) return 'row-drop';
      if (a > 0) return 'row-allow';
      return '';
    },

    rowLabel(row) {
      switch (this.mode) {
        case 'flows':
          return (row.src || '') + ' → ' + (row.dst || '') + ':' + (row.port || '*') + '/' + (row.proto || '') + ' [' + (row.dir || '') + ']' + (row.service ? ' ' + row.service : '');
        case 'sources': return row.key || row.src || '';
        case 'destinations': return row.key || row.dst || '';
        case 'ports': return (row.port || '') + (row.service ? ' (' + row.service + ')' : '') + (row.ratio != null ? ' [' + Math.round(row.ratio * 100) + '% drop]' : '');
        case 'protocols': return row.proto || row.protocol || '';
        case 'apps': return row.app || row.name || '';
        default: return '';
      }
    },

    formatWindow(sec) {
      if (sec < 60) return sec + 's';
      if (sec < 3600) return Math.round(sec / 60) + 'm';
      return Math.round(sec / 3600) + 'h';
    },

    renderCharts() {
      this.renderSparkline();
      switch (this.mode) {
        case 'flows':
        case 'sources':
        case 'destinations':
          this.renderAreaChart();
          break;
        case 'ports':
          this.renderTreemap();
          break;
        case 'protocols':
          this.renderDonut();
          break;
      }
      // Sankey for flows mode
      if (this.mode === 'flows') this.renderSankey();
    },

    renderSparkline() {
      const data = Alpine.store('traffic').sparkline;
      if (!this.sparkChart) this.sparkChart = makeChart(this.$refs.sparklineChart);
      if (!this.sparkChart) return;
      if (!data || data.length === 0) { clearChart(this.sparkChart); return; }
      this.sparkChart.setOption({
        ...echartsTheme(),
        grid: { top: 2, bottom: 2, left: 0, right: 0 },
        xAxis: { show: false, data: data.map((_, i) => i) },
        yAxis: { show: false },
        series: [{
          type: 'line',
          data: data,
          smooth: true,
          symbol: 'none',
          lineStyle: { width: 1.5, color: '#38bdf8' },
          areaStyle: { color: { type: 'linear', x: 0, y: 0, x2: 0, y2: 1,
            colorStops: [{ offset: 0, color: 'rgba(56,189,248,0.3)' }, { offset: 1, color: 'rgba(56,189,248,0)' }]
          }}
        }]
      });
    },

    renderAreaChart() {
      const rows = this.filteredRows.slice(0, 10);
      if (!this.areaChart) this.areaChart = makeChart(this.$refs.trafficChart);
      if (!this.areaChart) return;
      if (rows.length === 0) { clearChart(this.areaChart); return; }
      // Barras horizontais: os rótulos são endereços longos. Em barras
      // verticais eles saíam rotacionados, truncados e sobrepostos —
      // duplicavam a tabela acima com legibilidade pior. O eixo Y acomoda o
      // texto e o tooltip mostra o rótulo completo.
      const full = rows.map(r => this.rowLabel(r));
      const labels = full.map(l => (l.length > 34 ? l.slice(0, 33) + '…' : l)).reverse();
      const allowData = rows.map(r => r.allowed ?? r.allow ?? 0).reverse();
      const dropData = rows.map(r => r.dropped ?? r.drop ?? 0).reverse();
      const fullRev = full.slice().reverse();
      this.areaChart.setOption({
        ...echartsTheme(),
        tooltip: {
          trigger: 'axis', axisPointer: { type: 'shadow' }, ...echartsTheme().tooltip,
          formatter: (ps) => {
            if (!ps || !ps.length) return '';
            const head = esc(fullRev[ps[0].dataIndex] || '');
            return head + '<br>' + ps.map(p => p.marker + ' ' + p.seriesName + ': <b>' + p.value + '</b>').join('<br>');
          }
        },
        legend: { data: ['Allow', 'Drop'], ...echartsTheme().legend },
        grid: { top: 30, bottom: 10, left: 8, right: 16, containLabel: true },
        xAxis: { type: 'value' },
        yAxis: { type: 'category', data: labels, axisLabel: { fontSize: 10 } },
        series: [
          { name: 'Allow', type: 'bar', stack: 'total', data: allowData, itemStyle: { color: '#22c55e' } },
          { name: 'Drop', type: 'bar', stack: 'total', data: dropData, itemStyle: { color: '#ef4444' } }
        ]
      });
    },

    renderTreemap() {
      const rows = this.filteredRows;
      if (!this.treemapChart) this.treemapChart = makeChart(this.$refs.treemapChart);
      if (!this.treemapChart) return;
      if (rows.length === 0) { clearChart(this.treemapChart); return; }
      const data = rows.map(r => {
        const total = r.total || 0;
        const ratio = r.ratio ?? ((r.dropped ?? r.drop ?? 0) / Math.max(total, 1));
        return {
          name: (r.port || '?') + (r.service ? ' (' + r.service + ')' : ''),
          value: total,
          itemStyle: {
            color: ratio > 0.5 ? '#ef4444' : ratio > 0.2 ? '#eab308' : '#22c55e'
          }
        };
      });
      this.treemapChart.setOption({
        ...echartsTheme(),
        tooltip: { ...echartsTheme().tooltip },
        series: [{
          type: 'treemap',
          data: data,
          roam: false,
          breadcrumb: { show: false },
          label: { show: true, fontSize: 11, color: '#fff' }
        }]
      });
    },

    renderDonut() {
      const rows = this.filteredRows;
      if (!this.donutChart) this.donutChart = makeChart(this.$refs.donutChart);
      if (!this.donutChart) return;
      if (rows.length === 0) { clearChart(this.donutChart); return; }
      const data = rows.map(r => ({ name: r.proto || r.protocol || '?', value: r.total || 0 }));
      this.donutChart.setOption({
        ...echartsTheme(),
        tooltip: { trigger: 'item', ...echartsTheme().tooltip },
        series: [{
          type: 'pie',
          radius: ['40%', '70%'],
          data: data,
          label: { show: true, fontSize: 12 },
          emphasis: { itemStyle: { shadowBlur: 10, shadowOffsetX: 0, shadowColor: 'rgba(0,0,0,0.5)' } }
        }]
      });
    },

    renderSankey() {
      const rows = (Alpine.store('traffic').summary?.topFlows || []).slice(0, 8);
      if (!this.sankeyChart) this.sankeyChart = makeChart(this.$refs.sankeyChart);
      if (!this.sankeyChart) return;
      if (rows.length === 0) { clearChart(this.sankeyChart); return; }
      const nodes = new Set();
      const links = [];
      rows.forEach(r => {
        const src = r.src || '?';
        const port = (r.port || '?') + '/' + (r.proto || '');
        const dst = r.dst || '?';
        nodes.add(src);
        nodes.add(port);
        nodes.add(dst);
        links.push({ source: src, target: port, value: r.total || 1 });
        links.push({ source: port, target: dst, value: r.total || 1 });
      });
      this.sankeyChart.setOption({
        ...echartsTheme(),
        tooltip: { trigger: 'item', ...echartsTheme().tooltip },
        series: [{
          type: 'sankey',
          data: [...nodes].map(n => ({ name: n })),
          links: links,
          emphasis: { focus: 'adjacency' },
          lineStyle: { color: 'gradient', curveness: 0.5 },
          label: { fontSize: 10 }
        }]
      });
    }
  };
}

/* ---------------------------------------------------------------------------
   STATUS PANEL
   --------------------------------------------------------------------------- */
function wufwStatusPanel() {
  return {
    get defaultsText() {
      const d = Alpine.store('status').defaults;
      if (!d || Object.keys(d).length === 0) return 'desconhecido';
      return (d.incoming || '?') + ' in / ' + (d.outgoing || '?') + ' out';
    },
    formatRemaining(sec) {
      return ago(sec);
    }
  };
}

/* ---------------------------------------------------------------------------
   ALERTS PANEL
   --------------------------------------------------------------------------- */
function wufwAlertsPanel() {
  return {
    get alerts() { return Alpine.store('traffic').alerts; },
    alertIcon(kind) {
      switch ((kind || '').toString().toLowerCase()) {
        case 'portscan': return '\u{1F6A8}';
        case 'bruteforce': return '\u{1F512}';
        case 'newsource':
        case 'newexternalsource': return '\u{1F310}';
        default: return '\u{26A0}\u{FE0F}';
      }
    }
  };
}

/* ---------------------------------------------------------------------------
   ADVISOR PANEL
   --------------------------------------------------------------------------- */
function wufwAdvisorPanel() {
  return {
    chatMessage: '',
    get messages() { return Alpine.store('advisor').messages; },
    get advisorLoading() { return Alpine.store('advisor').loading; },
    get advisorConfigured() {
      const c = Alpine.store('advisor').config;
      return c && (c.configured || c.endpoint);
    },

    async sendChat() {
      const msg = this.chatMessage.trim();
      if (!msg) return;
      const a = Alpine.store('advisor');
      a.messages.push({ role: 'user', text: msg });
      this.chatMessage = '';
      a.loading = true;
      // Scroll to bottom
      this.$nextTick(() => {
        const el = this.$refs.chatMessages;
        if (el) el.scrollTop = el.scrollHeight;
      });
      // Send via WS (preferred) or REST
      if (Alpine.store('ws').connected) {
        wsSend({ type: 'advisor-request', message: msg });
      } else {
        try {
          const res = await fetch('/api/advisor/chat', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ message: msg })
          });
          const json = await res.json();
          a.loading = false;
          if (json.data || json.text) {
            const d = json.data || json;
            a.messages.push({
              role: 'assistant',
              text: d.text || '',
              commands: d.commands || [],
              tables: d.tables || [],
              severity: d.severity || 'info',
              source: d.source || 'expert'
            });
          }
        } catch (e) {
          a.loading = false;
          a.messages.push({ role: 'assistant', text: 'Erro ao consultar: ' + e.message, severity: 'error' });
        }
      }
      this.$nextTick(() => {
        const el = this.$refs.chatMessages;
        if (el) el.scrollTop = el.scrollHeight;
      });
    },

    renderMarkdown(text) {
      return mdInline(text);
    },

    copyToClipboard(text) {
      if (navigator.clipboard) {
        navigator.clipboard.writeText(text);
      }
    }
  };
}

/* ---------------------------------------------------------------------------
   HISTORY PANEL
   --------------------------------------------------------------------------- */
function wufwHistoryPanel() {
  return {
    range: '24h',
    timelineChart: null,
    heatmapChart: null,
    topSourcesChart: null,
    topPortsChart: null,

    init() {
      this.$nextTick(() => {
        this.timelineChart = makeChart(this.$refs.historyTimeline);
        this.heatmapChart = makeChart(this.$refs.historyHeatmap);
        this.topSourcesChart = makeChart(this.$refs.historyTopSources);
        this.topPortsChart = makeChart(this.$refs.historyTopPorts);
      });
      Alpine.effect(() => {
        const d = Alpine.store('history').data;
        if (d) this.$nextTick(() => this.renderHistory());
      });
    },

    get historyData() { return Alpine.store('history').data; },
    get hasData() {
      const p = this.historyData;
      return !!(p && Array.isArray(p.buckets) && p.buckets.length > 0);
    },
    get error() { return Alpine.store('api').errors.history; },

    async setRange(r) {
      this.range = r;
      Alpine.store('history').range = r;
      const json = await apiGet('/api/history?range=' + r, 'history');
      if (json === null) return;
      Alpine.store('history').data = normalizeHistoryPayload(json);
    },

    renderHistory() {
      const payload = this.historyData || {};
      const data = Array.isArray(payload) ? payload : (payload.buckets || []);
      if (!data || data.length === 0) {
        // Trocar de faixa para uma sem dados deixava os gráficos da faixa
        // anterior na tela, rotulados com o novo período.
        [this.timelineChart, this.heatmapChart, this.topSourcesChart, this.topPortsChart].forEach(clearChart);
        return;
      }
      this.renderTimeline(data);
      this.renderHeatmap(data);
      this.renderTopSources(payload);
      this.renderTopPorts(payload);
    },

    renderTimeline(data) {
      if (!this.timelineChart) return;
      const times = data.map(b => fmtTime(b.t));
      const allows = data.map(b => b.allow ?? 0);
      const drops = data.map(b => b.drop ?? 0);
      this.timelineChart.setOption({
        ...echartsTheme(),
        tooltip: { trigger: 'axis', ...echartsTheme().tooltip },
        legend: { data: ['Allow', 'Drop'], ...echartsTheme().legend },
        grid: { top: 30, bottom: 30, left: 10, right: 10, containLabel: true },
        xAxis: { type: 'category', data: times, axisLabel: { fontSize: 10 } },
        yAxis: { type: 'value' },
        dataZoom: [{ type: 'inside' }],
        series: [
          { name: 'Allow', type: 'line', stack: 'total', areaStyle: { opacity: 0.3 }, data: allows, itemStyle: { color: '#22c55e' }, symbol: 'none', smooth: true },
          { name: 'Drop', type: 'line', stack: 'total', areaStyle: { opacity: 0.3 }, data: drops, itemStyle: { color: '#ef4444' }, symbol: 'none', smooth: true }
        ]
      });
    },

    renderHeatmap(data) {
      if (!this.heatmapChart) return;
      // Aggregate by day-of-week and hour
      const map = {};
      data.forEach(b => {
        const d = new Date(b.t);
        const day = d.getDay();
        const hour = d.getHours();
        const key = day + ',' + hour;
        map[key] = (map[key] || 0) + (b.drop ?? 0);
      });
      const heatData = [];
      for (let day = 0; day < 7; day++) {
        for (let hour = 0; hour < 24; hour++) {
          heatData.push([hour, day, map[day + ',' + hour] || 0]);
        }
      }
      const days = ['Dom', 'Seg', 'Ter', 'Qua', 'Qui', 'Sex', 'Sáb'];
      const hours = Array.from({ length: 24 }, (_, i) => i + 'h');
      this.heatmapChart.setOption({
        ...echartsTheme(),
        tooltip: { ...echartsTheme().tooltip, formatter: p => days[p.value[1]] + ' ' + hours[p.value[0]] + ' — ' + p.value[2] + ' drops' },
        grid: { top: 10, bottom: 30, left: 40, right: 10 },
        xAxis: { type: 'category', data: hours, splitArea: { show: true }, axisLabel: { fontSize: 9 } },
        yAxis: { type: 'category', data: days, splitArea: { show: true } },
        visualMap: { min: 0, max: Math.max(...heatData.map(d => d[2]), 1), calculable: true, orient: 'horizontal', left: 'center', bottom: 0, inRange: { color: ['#1e293b', '#eab308', '#ef4444'] }, textStyle: { color: '#94a3b8' } },
        series: [{ type: 'heatmap', data: heatData, label: { show: false }, emphasis: { itemStyle: { shadowBlur: 10, shadowColor: 'rgba(0,0,0,0.5)' } } }]
      });
    },

    renderTopSources(payload) {
      if (!this.topSourcesChart) return;
      const src = (payload && payload.topSources) || [];
      if (src.length === 0) { clearChart(this.topSourcesChart); return; }
      const labels = src.slice(0, 15).map(s => s.key || '?').reverse();
      const vals = src.slice(0, 15).map(s => s.total || 0).reverse();
      this.topSourcesChart.setOption({
        ...echartsTheme(),
        tooltip: { ...echartsTheme().tooltip },
        grid: { top: 10, bottom: 10, left: 10, right: 20, containLabel: true },
        xAxis: { type: 'value' },
        yAxis: { type: 'category', data: labels, axisLabel: { fontSize: 10 } },
        series: [{ type: 'bar', data: vals, itemStyle: { color: '#38bdf8' } }]
      });
    },

    renderTopPorts(payload) {
      if (!this.topPortsChart) return;
      const ports = (payload && payload.topPorts) || [];
      if (ports.length === 0) { clearChart(this.topPortsChart); return; }
      const labels = ports.slice(0, 15).map(p => p.port || '?').reverse();
      const vals = ports.slice(0, 15).map(p => p.total || 0).reverse();
      this.topPortsChart.setOption({
        ...echartsTheme(),
        tooltip: { ...echartsTheme().tooltip },
        grid: { top: 10, bottom: 10, left: 10, right: 20, containLabel: true },
        xAxis: { type: 'value' },
        yAxis: { type: 'category', data: labels, axisLabel: { fontSize: 10 } },
        series: [{ type: 'bar', data: vals, itemStyle: { color: '#eab308' } }]
      });
    }
  };
}

/* ---------------------------------------------------------------------------
   RULES PANEL
   --------------------------------------------------------------------------- */
function wufwRulesPanel() {
  return {
    expandedRule: null,
    get rules() { return Alpine.store('status').rules; },
    toggleRule(i) {
      this.expandedRule = this.expandedRule === i ? null : i;
    },
    formatExpiry(iso) {
      return iso ? 'expira ' + fmtDate(iso) : '';
    }
  };
}

/* ---------------------------------------------------------------------------
   AUDIT PANEL
   --------------------------------------------------------------------------- */
function wufwAuditPanel() {
  return {
    gaugeChart: null,
    get auditData() { return Alpine.store('advisor').auditData; },
    get score() {
      const d = this.auditData;
      if (!d) return null;
      // Calculate score from checks/issues
      if (d.score != null) return d.score;
      const checks = d.checks || d.issues || [];
      if (checks.length === 0) return 100;
      const errs = checks.filter(c => c.level === 'error').length;
      const warns = checks.filter(c => c.level === 'warn').length;
      return Math.max(0, 100 - errs * 15 - warns * 5);
    },
    get scoreBadge() {
      const s = this.score;
      if (s === null) return 'badge-muted';
      if (s >= 80) return 'badge-success';
      if (s >= 50) return 'badge-warning';
      return 'badge-danger';
    },
    get issues() {
      const d = this.auditData;
      if (!d) return [];
      return d.checks || d.issues || [];
    },

    init() {
      this.$nextTick(() => {
        this.gaugeChart = makeChart(this.$refs.auditGauge);
      });
      Alpine.effect(() => {
        const d = this.auditData;
        if (d) this.$nextTick(() => this.renderGauge());
      });
    },

    renderGauge() {
      if (!this.gaugeChart || this.score === null) return;
      const s = this.score;
      const color = s >= 80 ? '#22c55e' : s >= 50 ? '#eab308' : '#ef4444';
      this.gaugeChart.setOption({
        ...echartsTheme(),
        series: [{
          type: 'gauge',
          min: 0, max: 100,
          progress: { show: true, width: 14, itemStyle: { color } },
          axisLine: { lineStyle: { width: 14, color: [[1, '#334155']] } },
          axisTick: { show: false },
          splitLine: { show: false },
          axisLabel: { show: false },
          pointer: { show: false },
          anchor: { show: false },
          title: { show: true, fontSize: 14, color: color, offsetCenter: [0, '30%'] },
          detail: { valueAnimation: true, fontSize: 28, color: color, offsetCenter: [0, '0%'], formatter: '{value}' },
          data: [{ value: s, name: s >= 80 ? 'Bom' : s >= 50 ? 'Atenção' : 'Crítico' }]
        }]
      });
    }
  };
}

/* ---------------------------------------------------------------------------
   LOGS PANEL
   --------------------------------------------------------------------------- */
function wufwLogsPanel() {
  return {
    entries: [],
    page: 1,
    perPage: 50,
    drops: false,
    allows: false,
    portFilter: '',
    protoFilter: '',
    fromFilter: '',
    histChart: null,

    init() {
      this.loadLogs();
      this.$nextTick(() => {
        this.histChart = makeChart(this.$refs.logHistogram);
      });
    },

    get totalPages() { return Math.max(1, Math.ceil(this.entries.length / this.perPage)); },
    get paginatedEntries() {
      const start = (this.page - 1) * this.perPage;
      return this.entries.slice(start, start + this.perPage);
    },

    get error() { return Alpine.store('api').errors.logs; },

    async loadLogs() {
      const params = new URLSearchParams();
      params.set('lines', '500');
      if (this.drops) params.set('drops', 'true');
      if (this.allows) params.set('allows', 'true');
      if (this.portFilter) params.set('port', this.portFilter);
      if (this.protoFilter) params.set('proto', this.protoFilter);
      if (this.fromFilter) params.set('from', this.fromFilter);
      const json = await apiGet('/api/logs?' + params.toString(), 'logs');
      if (json === null) return;
      this.entries = Array.isArray(json) ? json : (json.data?.entries || []);
      this.page = 1;
      this.$nextTick(() => this.renderHistogram());
    },

    formatLogTime(ts) {
      return fmtTime(ts);
    },

    renderHistogram() {
      if (!this.histChart) return;
      if (this.entries.length === 0) { clearChart(this.histChart); return; }
      // Aggregate by minute
      const counts = {};
      this.entries.forEach(e => {
        if (!e.ts) return;
        const d = new Date(e.ts);
        const key = d.getHours() + ':' + String(d.getMinutes()).padStart(2, '0');
        counts[key] = (counts[key] || 0) + 1;
      });
      const keys = Object.keys(counts).sort();
      const vals = keys.map(k => counts[k]);
      this.histChart.setOption({
        ...echartsTheme(),
        tooltip: { ...echartsTheme().tooltip },
        grid: { top: 10, bottom: 20, left: 10, right: 10, containLabel: true },
        xAxis: { type: 'category', data: keys, axisLabel: { fontSize: 9, rotate: 45 } },
        yAxis: { type: 'value' },
        series: [{ type: 'bar', data: vals, itemStyle: { color: '#38bdf8' } }]
      });
    }
  };
}

/* ---------------------------------------------------------------------------
   DETAIL DRAWER HELPERS
   --------------------------------------------------------------------------- */
function addressClassBadge(cls) {
  if (!cls) return 'badge-muted';
  const lc = cls.toLowerCase();
  if (lc.includes('internet')) return 'addr-internet';
  if (lc.includes('local')) return 'addr-local';
  if (lc.includes('cgnat') || lc.includes('vpn')) return 'addr-cgnat';
  if (lc.includes('multicast')) return 'addr-multicast';
  return 'badge-muted';
}

function formatDetailTime(info) {
  if (!info) return '';
  const parts = [];
  if (info.first) parts.push('primeiro ' + fmtTime(info.first));
  if (info.last) parts.push('último ' + fmtTime(info.last));
  return parts.join(' · ');
}

function copyToClipboard(text) {
  if (navigator.clipboard && text) {
    navigator.clipboard.writeText(text);
  }
}

/* ---------------------------------------------------------------------------
   GLOBAL HELPERS (accessible from x-data components)
   --------------------------------------------------------------------------- */
function adjustWindowGlobal(dir) {
  const t = Alpine.store('traffic');
  const steps = [5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 14400, 28800, 43200, 86400];
  let idx = steps.findIndex(s => s >= t.window);
  if (idx < 0) idx = steps.length - 1;
  if (dir > 0) idx = Math.min(idx + 1, steps.length - 1);
  else idx = Math.max(idx - 1, 0);
  t.window = steps[idx];
  sendViewState();
}
