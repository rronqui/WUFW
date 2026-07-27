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

function storageGet(key) {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function storageSet(key, value) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Preferências locais são opcionais; a interface continua funcional sem elas.
  }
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

function normalizeHistoryPayload(json) {
  if (!json) return { buckets: [], topSources: [], topPorts: [], alerts: [] };
  // API may wrap as {data:{...}} or return the object/array directly.
  const payload = json.data || json;
  if (Array.isArray(payload)) {
    return { buckets: payload, topSources: [], topPorts: [], alerts: [] };
  }
  return {
    buckets: payload.buckets || [],
    topSources: payload.topSources || [],
    topPorts: payload.topPorts || [],
    alerts: payload.alerts || []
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

function matchFilter(row, f, mode = 'flows') {
  if (!f || Object.keys(f).length === 0) return true;
  if (f.action === 'drop' && (row.dropped ?? row.drop ?? 0) === 0) return false;
  if (f.action === 'allow' && (row.allowed ?? row.allow ?? 0) === 0) return false;
  // As visões agregadas não carregam todas as dimensões do fluxo. O servidor
  // já aplica o filtro antes de agregá-las; no cliente só se revalida a
  // dimensão que a própria linha representa. Tratar key de Destinos como
  // origem, por exemplo, fazia um filtro "from" apagar a tabela inteira.
  if (mode === 'sources') {
    return !f.from || String(row.key || row.src || '').includes(f.from);
  }
  if (mode === 'destinations') {
    return !f.to || String(row.key || row.dst || '').includes(f.to);
  }
  if (mode === 'ports') {
    const rp = String(row.port || '');
    if (f.port && !f.port.split(',').includes(rp)) return false;
    if (f.notPort && f.notPort.split(',').includes(rp)) return false;
    return true;
  }
  if (mode === 'protocols') {
    return !f.proto || String(row.proto || row.protocol || '').toLowerCase() === String(f.proto).toLowerCase();
  }
  if (mode === 'apps') return true;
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
  for (const el of document.querySelectorAll('.topbar, .filter-strip, .context-bar, .shell, .footer, .banner')) {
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
    const fallback = document.querySelector('.workspace section:not([style*="display: none"]) .row-detail-btn') ||
      document.querySelector('.navitem-active') || document.body;
    if (fallback && typeof fallback.focus === 'function') fallback.focus();
  };
}

function mdInline(text) {
  if (!text) return '';
  const inline = value => {
    let s = esc(value);
    s = s.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
    s = s.replace(/`([^`]+)`/g, '<code>$1</code>');
    return s;
  };
  const cells = line => line.trim().replace(/^\|/, '').replace(/\|$/, '')
    .split('|').map(c => c.trim());
  const tableDivider = line =>
    /^\s*\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)+\|?\s*$/.test(line || '');

  const lines = String(text).replace(/\r\n?/g, '\n').split('\n');
  const html = [];
  for (let i = 0; i < lines.length;) {
    const line = lines[i];
    const fence = line.match(/^\s*```[\w.+-]*\s*$/);
    if (fence) {
      const code = [];
      i++;
      while (i < lines.length && !/^\s*```\s*$/.test(lines[i])) code.push(lines[i++]);
      if (i < lines.length) i++;
      html.push('<pre><code>' + esc(code.join('\n')) + '</code></pre>');
      continue;
    }
    if (!line.trim()) { i++; continue; }
    if (/^\s*(?:-{3,}|\*{3,}|_{3,})\s*$/.test(line)) {
      html.push('<hr>');
      i++;
      continue;
    }

    if (i + 1 < lines.length && line.includes('|') && tableDivider(lines[i + 1])) {
      const header = cells(line);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].includes('|') && lines[i].trim()) {
        rows.push(cells(lines[i++]));
      }
      html.push(
        '<div class="chat-tables"><table class="data-table data-table-compact"><thead><tr>' +
        header.map(c => '<th>' + inline(c) + '</th>').join('') +
        '</tr></thead><tbody>' +
        rows.map(row => '<tr>' + header.map((_, n) => '<td>' + inline(row[n] || '') + '</td>').join('') + '</tr>').join('') +
        '</tbody></table></div>'
      );
      continue;
    }

    const heading = line.match(/^\s*(#{1,4})\s+(.+)$/);
    if (heading) {
      const level = Math.min(4, heading[1].length + 2);
      html.push('<h' + level + '>' + inline(heading[2]) + '</h' + level + '>');
      i++;
      continue;
    }
    const quote = line.match(/^\s*>\s?(.*)$/);
    if (quote) {
      html.push('<blockquote>' + inline(quote[1]) + '</blockquote>');
      i++;
      continue;
    }
    const bullet = line.match(/^\s*[-*]\s+(.+)$/);
    if (bullet) {
      const items = [];
      while (i < lines.length) {
        const item = lines[i].match(/^\s*[-*]\s+(.+)$/);
        if (!item) break;
        items.push('<li>' + inline(item[1]) + '</li>');
        i++;
      }
      html.push('<ul>' + items.join('') + '</ul>');
      continue;
    }
    const ordered = line.match(/^\s*\d+[.)]\s+(.+)$/);
    if (ordered) {
      const items = [];
      while (i < lines.length) {
        const item = lines[i].match(/^\s*\d+[.)]\s+(.+)$/);
        if (!item) break;
        items.push('<li>' + inline(item[1]) + '</li>');
        i++;
      }
      html.push('<ol>' + items.join('') + '</ol>');
      continue;
    }

    const paragraph = [line.trim()];
    i++;
    while (i < lines.length && lines[i].trim() &&
      !/^\s*(?:```|#{1,4}\s|>\s?|[-*]\s+|\d+[.)]\s+|(?:-{3,}|\*{3,}|_{3,})\s*$)/.test(lines[i]) &&
      !(i + 1 < lines.length && lines[i].includes('|') && tableDivider(lines[i + 1]))) {
      paragraph.push(lines[i].trim());
      i++;
    }
    html.push('<p>' + inline(paragraph.join(' ')) + '</p>');
  }
  return html.join('');
}

/* ---------------------------------------------------------------------------
   ECHARTS THEME
   --------------------------------------------------------------------------- */
// Os gráficos ignoravam o sistema de design: tinham 9px, 10px e 11px cravados
// no código, abaixo do piso de 12px da interface e sem seguir o tamanho de
// fonte do navegador. Aqui a tipografia dos gráficos sai dos mesmos tokens.
function chartFontPx() {
  const raiz = parseFloat(getComputedStyle(document.documentElement).fontSize) || 16;
  const xs = getComputedStyle(document.documentElement).getPropertyValue('--fs-xs').trim();
  const rem = parseFloat(xs) || 0.75;
  return Math.max(12, Math.round(rem * raiz));
}

function echartsThemeBase() {
  const cs2 = getComputedStyle(document.documentElement);
  const v = (n, f) => cs2.getPropertyValue(n).trim() || f;
  const fs = chartFontPx();
  return {
    backgroundColor: 'transparent',
    textStyle: { color: v('--text-secondary', '#94a3b8'), fontSize: fs },
    tooltip: {
      backgroundColor: v('--bg-secondary', '#1e293b'),
      borderColor: v('--border', '#334155'),
      textStyle: { color: v('--text-primary', '#f1f5f9'), fontSize: fs }
    },
    legend: { textStyle: { color: v('--text-secondary', '#94a3b8'), fontSize: fs } }
  };
}

function echartsTheme() {
  const cs2 = getComputedStyle(document.documentElement);
  const v = (n, f) => cs2.getPropertyValue(n).trim() || f;
  const fs = chartFontPx();
  return {
    backgroundColor: 'transparent',
    textStyle: { color: v('--text-secondary', '#94a3b8'), fontSize: fs },
    title: { textStyle: { color: v('--text-primary', '#f1f5f9'), fontSize: fs } },
    tooltip: {
      backgroundColor: v('--bg-secondary', '#1e293b'),
      borderColor: v('--border', '#334155'),
      textStyle: { color: v('--text-primary', '#f1f5f9'), fontSize: fs }
    },
    legend: { textStyle: { color: v('--text-secondary', '#94a3b8'), fontSize: fs } },
    xAxis: { axisLine: { lineStyle: { color: v('--border', '#334155') } },
             axisLabel: { fontSize: fs, color: v('--text-muted', '#8493a8') } },
    yAxis: { axisLine: { lineStyle: { color: v('--border', '#334155') } },
             axisLabel: { fontSize: fs, color: v('--text-muted', '#8493a8') },
             splitLine: { lineStyle: { color: v('--border', '#334155'), type: 'dashed' } } }
  };
}

// Rótulos de categoria aqui são endereços e fluxos ("192.168.15.10 →
// 185.199.108.153:9200/TCP [OUT]"), frequentemente mais largos que a coluna do
// gráfico. Com containLabel:true e a calha de rótulos maior que o contêiner, o
// ECharts degenera: a área de plotagem fica sem largura útil, o eixo de valor
// aparece espelhado (80→0) e os rótulos são desenhados POR CIMA das barras.
// Limitar a largura do rótulo mantém a calha previsível em qualquer viewport;
// o texto completo continua no tooltip e na tabela ao lado.
// "2001:4860:4860::8888:443" é um endereço IPv6 VÁLIDO por si só — colado sem
// colchetes, não há como o operador saber onde termina o endereço e começa a
// porta. Mesmo problema em "::1:8420". Em IPv4 o limite é óbvio; em IPv6 não.
// RFC 5952 §6: colchetes quando o endereço aparece junto da porta.
function hostPorta(host, porta) {
  const h = host || '';
  const p = (porta === 0 || porta) ? String(porta) : '';
  const alvo = h.includes(':') ? '[' + h + ']' : h;
  return alvo + ':' + (p || '*');
}

// O ETW entrega o caminho completo do device NT
// ("\device\harddiskvolume3\...\chrome.exe"). Numa célula de tabela isso
// empurra todas as outras colunas para fora; o que identifica é o executável.
// O caminho inteiro fica no title do <td>.
function nomeDoPrograma(caminho) {
  const p = String(caminho || '').trim();
  if (!p) return '—';
  const partes = p.split(/[\\/]/);
  return partes[partes.length - 1] || p;
}

function catAxisLabel(chart, max) {
  const w = (chart && chart.getWidth && chart.getWidth()) || 0;
  const teto = max || 180;
  const cap = w > 0 ? Math.max(60, Math.min(teto, Math.round(w * 0.42))) : teto;
  return {
    fontSize: chartFontPx(), width: cap,
    overflow: 'truncate', ellipsis: '…', hideOverlap: true
  };
}

function makeChart(el) {
  if (!el || !window.echarts) return null;
  const c = echarts.init(el, null, { renderer: 'canvas' });
  c.__wufwConfigured = false;
  const setOption = c.setOption.bind(c);
  c.setOption = (option, ...args) => {
    setOption(option, ...args);
    c.__wufwConfigured = Boolean(option && Array.isArray(option.series) && option.series.length);
  };
  const resize = () => {
    if (!c.__wufwConfigured || el.clientWidth === 0 || el.clientHeight === 0) return;
    try { c.resize(); } catch {}
  };
  const ro = new ResizeObserver(resize);
  ro.observe(el);
  // Um gráfico criado enquanto o contêiner está oculto nasce com 0px e
  // continua esmagado depois — o histograma de Logs virava um borrão de 20px
  // com os rótulos empilhados. IntersectionObserver remede assim que aparece.
  if (typeof IntersectionObserver === 'function') {
    const io = new IntersectionObserver((ents) => {
      for (const e of ents) if (e.isIntersecting) resize();
    });
    io.observe(el);
  }
  return c;
}

// Um gráfico sem dados novos mantinha os dados ANTIGOS desenhados: a tabela
// dizia "nenhum evento na janela" e logo abaixo o gráfico exibia tráfego que
// não existia mais. Em ferramenta de firewall isso é informação falsa.
function clearChart(chart) {
  if (!chart || typeof chart.clear !== 'function') return;
  try {
    // ECharts 5.6 lança internamente ao limpar uma instância que ainda nunca
    // recebeu série (caso comum ao abrir Histórico sem dados).
    const option = typeof chart.getOption === 'function' ? chart.getOption() : null;
    if (!option || !Array.isArray(option.series) || option.series.length === 0) return;
    chart.clear();
    chart.__wufwConfigured = false;
  } catch {}
}

/* ---------------------------------------------------------------------------
   ALPINE STORES
   --------------------------------------------------------------------------- */
document.addEventListener('alpine:init', () => {
  Alpine.store('ws', { connected: false, elevated: null, reconnectIn: 0, source: 'file', sourceReason: null });
  Alpine.store('traffic', {
    summary: null, alerts: [], blindSpots: [], context: '', beacons: [],
    mode: 'flows', selected: -1, detail: null, detailInfo: null,
    detailOpen: false,
    paused: false, dropsOnly: false, allowsOnly: false, showNoise: false,
    window: 60, filterInput: null, capHit: false,
    sparkline: [], lost: 0, logAccessible: true, historyPaused: false
  });
  Alpine.store('status', {
    active: false, defaults: {}, logging: '', drift: null,
    rules: [], temporary: [], generation: 0
  });
  Alpine.store('advisor', { messages: [], loading: false, config: null });
  Alpine.store('history', { range: '24h', data: { buckets: [], topSources: [], topPorts: [], alerts: [] } });
  Alpine.store('globalFilter', {
    from: null, to: null, port: null, notPort: null,
    proto: null, direction: null, action: null, app: null,
    label: null
  });
  // Erros de consulta por painel. Sem isto, uma falha de rede era engolida por
  // catch{} e o painel exibia o estado vazio — o usuário concluía que não havia
  // regras/logs/histórico quando na verdade a consulta falhou.
  Alpine.store('api', { errors: { rules: null, audit: null, history: null, advisor: null, logs: null, exposure: null } });
  // Contagem no store para o badge da navegação existir mesmo com a seção
  // Exposição nunca aberta — a superfície é a pergunta que o operador precisa
  // ver sem ir procurar.
  Alpine.store('exposure', { exposed: 0, loaded: false });
  // Nomes reversos, compartilhados entre painéis: o mesmo IP aparece no
  // alerta, na tabela e no drawer, e resolver três vezes gastaria três vezes
  // o orçamento do servidor. undefined = nunca pedido; null = pedido e sem
  // nome — a distinção evita ficar repedindo o que não resolve.
  Alpine.store('dns', {
    // { ip: { v: nome|null, at: epochMs } }
    entradas: {},
    pendentes: {},
    // O servidor reconsulta um timeout após 30s. Se o cliente guardasse o null
    // para sempre, uma falha momentânea esconderia o nome até recarregar a
    // página. Cinco minutos deixa a falha cicatrizar sem repetir consulta
    // inútil a cada passada.
    ttlNuloMs: 300000,

    nome(ip) { return this.entradas[ip]?.v ?? null; },
    _precisa(ip) {
      if (!ip || this.pendentes[ip]) return false;
      const e = this.entradas[ip];
      if (e === undefined) return true;
      if (e.v) return false;                                   // já tem nome
      return (Date.now() - e.at) > this.ttlNuloMs;             // null envelhecido
    },

    async resolver(ips) {
      const alvo = [...new Set((ips || []).filter(ip => this._precisa(ip)))].slice(0, 12);
      if (alvo.length === 0) return;
      alvo.forEach(ip => { this.pendentes[ip] = true; });
      try {
        const r = await fetch('/api/resolve?ips=' + encodeURIComponent(alvo.join(',')));
        if (r.ok) {
          const j = await r.json();
          const m = (j.data || j).names || {};
          const agora = Date.now();
          // Só grava o que o servidor de fato respondeu. O que ficou de fora
          // (orçamento estourado) segue ausente e é repedido — gravar null ali
          // marcaria como "sem nome" algo nunca consultado.
          Object.keys(m).forEach(ip => { this.entradas[ip] = { v: m[ip], at: agora }; });
        }
      } catch (e) { /* não grava nada; próxima passada tenta de novo */ }
      finally { alvo.forEach(ip => { delete this.pendentes[ip]; }); }
    }
  });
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
    // Uma reconexão cria um novo cliente no servidor, com preferências padrão.
    // Reenvie a visão mantida no store para filtros, janela, pausa e aba não
    // divergirem silenciosamente dos dados agregados recebidos.
    sendViewState();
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
    const advisor = Alpine.store('advisor');
    if (advisor.loading) {
      advisor.loading = false;
      advisor.messages.push({
        role: 'assistant',
        text: 'A conexão com o dashboard caiu antes da resposta. Tente novamente.',
        severity: 'error'
      });
    }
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
        // Só o ETW carrega o executável; a aba Apps depende disto e antes
        // ficava travada em desabilitada mesmo com o ETW disponível.
        if (msg.data.source) Alpine.store('ws').source = msg.data.source;
        if (msg.data.sourceReason) Alpine.store('ws').sourceReason = msg.data.sourceReason;
        if (msg.data.window) t.window = msg.data.window;
        if (typeof msg.data.historyPaused === 'boolean') t.historyPaused = msg.data.historyPaused;
      }
      break;

    case 'traffic':
      if (msg.data) {
        t.summary = msg.data;
        t.sparkline = msg.data.sparkline || [];
        t.lost = msg.data.lost || 0;
        t.beacons = msg.data.beacons || [];
        t.capHit = !!msg.data.capHit;
        t.historyPaused = !!msg.data.historyPaused;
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
        // Resolve na CHEGADA do alerta, não no getter: getter reexecuta a cada
        // render e disparar efeito colateral ali é convite a laço.
        if (normalized.source) Alpine.store('dns').resolver([normalized.source]);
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
          commands: advisorCommands(msg.data.commands),
          tables: advisorTables(msg.data.tables),
          severity: msg.data.severity || 'info',
          source: msg.data.source || 'expert',
          fallbackReason: msg.data.fallbackReason || null,
          contextTools: Array.isArray(msg.data.contextTools) ? msg.data.contextTools : [],
          contextPrivacy: msg.data.contextPrivacy || null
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
  const parts = [];
  // O filtro textual e os chips são cumulativos na interface. Antes, qualquer
  // filtro textual ocultava os chips do servidor; pior, chips sem action
  // (origem/destino/porta/protocolo) nunca eram enviados. A tabela local parecia
  // filtrada, mas as visões agregadas continuavam calculadas sobre todo o log.
  if (t.filterInput && t.filterInput.trim()) parts.push(t.filterInput.trim());
  if (gf.action === 'drop') parts.push('drops');
  if (gf.action === 'allow') parts.push('allows');
  if (gf.port) parts.push('port', gf.port);
  if (gf.notPort) parts.push('not-port', gf.notPort);
  if (gf.proto) parts.push('proto', gf.proto);
  if (gf.from) parts.push('from', gf.from);
  if (gf.to) parts.push('to', gf.to);
  if (gf.direction === 'in' || gf.direction === 'out') parts.push(gf.direction);
  if (gf.app) parts.push('app', gf.app);
  const filter = parts.join(' ');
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
    theme: storageGet('wufw-theme') || 'dark',
    showHelp: false,
    elevationDismissed: false,

    get defaultsText() {
      const d = Alpine.store('status').defaults;
      if (!d || Object.keys(d).length === 0) return 'desconhecido';
      return (d.incoming || '?') + ' in / ' + (d.outgoing || '?') + ' out';
    },

    /* --- navegação por seções --------------------------------------------
       Antes os 8 painéis eram renderizados juntos numa grade: 3 a 4 telas de
       rolagem e 22% da área vazia em tela larga, porque um card de 1100px
       convivia com outro de 163px. Uma seção por vez elimina o problema na
       origem — e cada seção ganha o layout que a sua informação pede. */
    view: 'overview',
    sections: [
      { id: 'overview', label: 'Visão geral', icon: '◫' },
      { id: 'traffic',  label: 'Tráfego',     icon: '⇄' },
      { id: 'history',  label: 'Histórico',   icon: '◴' },
      { id: 'rules',    label: 'Regras',      icon: '☷',
        badge: () => Alpine.store('status').rules.length || '' },
      { id: 'logs',     label: 'Logs',        icon: '≡' },
      { id: 'exposure', label: 'Exposição',   icon: '◎',
        // Só destaca quando há porta de fato exposta; "49 bloqueadas" no menu
        // vira ruído e some com o sinal que importa.
        badge: () => Alpine.store('exposure').exposed || '' },
      { id: 'audit',    label: 'Auditoria',   icon: '✓',
        // Só chama atenção quando há problema: contador sempre visível vira ruído.
        badge: () => {
          const d = Alpine.store('advisor').auditData;
          const n = ((d && (d.checks || d.issues)) || []).filter(c => c.level !== 'ok').length;
          return n || '';
        },
        badgeClass: () => 'badge-warning' },
      { id: 'advisor',  label: 'Consultor',   icon: '✉' }
    ],

    // Alertas não têm seção própria (vivem na Visão geral), mas precisam
    // aparecer na navegação quando existem.
    get alertCount() { return Alpine.store('traffic').alerts.length; },

    setView(id) {
      if (!this.sections.some(s => s.id === id)) return;
      this.view = id;
      storageSet('wufw-view', id);
      if (location.hash.slice(1) !== id) history.replaceState(null, '', '#' + id);
      // ECharts mede o contêiner na hora do setOption. Um gráfico que estava
      // em seção oculta ficou com tamanho zero; ao exibir, precisa remedir.
      this.$nextTick(() => requestAnimationFrame(() => {
        window.dispatchEvent(new Event('resize'));
      }));
    },

    init() {
      const temaDaUrl = new URLSearchParams(location.search).get('theme');
      if (temaDaUrl === 'light' || temaDaUrl === 'dark') this.theme = temaDaUrl;
      document.documentElement.setAttribute('data-theme', this.theme);
      // Check prefers-color-scheme for initial theme
      if (!temaDaUrl && !storageGet('wufw-theme')) {
        if (window.matchMedia('(prefers-color-scheme: light)').matches) {
          this.theme = 'light';
          document.documentElement.setAttribute('data-theme', 'light');
        }
      }
      // Seção inicial: âncora da URL tem prioridade sobre a última usada.
      const doHash = location.hash.slice(1);
      const salva = storageGet('wufw-view');
      const inicial = [doHash, salva].find(v => v && this.sections.some(s => s.id === v));
      if (inicial) this.view = inicial;
      window.addEventListener('hashchange', () => {
        const h = location.hash.slice(1);
        if (h && h !== this.view) this.setView(h);
      });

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
      gf.from = gf.to = gf.port = gf.notPort = gf.proto = gf.direction = gf.action = gf.app = gf.label = null;
      Alpine.store('traffic').filterInput = null;
      // O texto pertence ao componente, enquanto o filtro aplicado pertence ao
      // store. Limpar só o store deixava o campo exibindo um filtro que já não
      // existia e um novo Enter o reativava sem o operador perceber.
      const panel = document.querySelector('#panel-traffic');
      if (panel) Alpine.$data(panel).filterInput = '';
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
      storageSet('wufw-theme', this.theme);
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

    /* --- alertas acionáveis ------------------------------------------------
       Um portscan aparecia como texto morto. Pior: o alerta dura 120s mas as
       linhas somem da janela em 60s, então o operador lia "tocou 20 portas" e
       não tinha mais como ver a evidência. Estas ações ligam detecção →
       evidência → correção. O painel é somente leitura: o comando é copiado,
       nunca executado. */
    verEvidencia(alerta) {
      if (!alerta || !alerta.source) return;
      const gf = Alpine.store('globalFilter');
      gf.from = alerta.source;
      gf.action = 'drop';
      this.updateFilterLabel();
      sendViewState();
      this.setView('traffic');
    },

    comandoDeBloqueio(alerta) {
      if (!alerta || !alerta.source) return '';
      // A resposta precisa ser proporcional ao tipo de detecção, e igual à que
      // o texto do alerta recomenda. Força bruta numa porta pede 'limit'
      // (limita a taxa); varredura de portas pede bloqueio da origem.
      // O regex estava sem as barras invertidas (/portas+(d+)/): procurava
      // "porta" + vários "s" + vários "d" literais, nunca casava, e o botão
      // rotulado "Copiar limite" acabava copiando o 'deny' do fallback --
      // bloqueio da origem inteira em vez do limite de taxa na porta.
      const porta = alerta.text && alerta.text.match(/porta\s+(\d+)/);
      if (alerta.kind === 'bruteforce' && porta) {
        return 'wufw limit in from ' + alerta.source + ' to any port ' + porta[1] + ' proto tcp';
      }
      return 'wufw deny in from ' + alerta.source + ' to any';
    },

    rotuloDaAcao(alerta) {
      return (alerta && alerta.kind === 'bruteforce') ? 'Copiar limite' : 'Copiar bloqueio';
    },

    copiarBloqueio(alerta) {
      const cmd = this.comandoDeBloqueio(alerta);
      if (cmd) { copyToClipboard(cmd); this.copiado = alerta.id || alerta.source; 
                 setTimeout(() => { this.copiado = null; }, 2000); }
    },
    copiado: null,

    // Só os atalhos que têm efeito na seção atual. "1-6: visões" também era
    // enganoso: são as ABAS do Tráfego, não as seções do painel.
    atalhosDaSecao() {
      const comuns = 'g+tecla: seções · ?: ajuda';
      const filtros = 'd/a: drops/allows · n: ruído · p: pausar · +/−: janela';
      switch (this.view) {
        case 'traffic':
          return `${comuns} · ${Alpine.store('ws').source === 'etw' ? '1-6' : '1-5'}: abas · ${filtros} · f: filtro`;
        case 'overview':
          return `${comuns} · ${filtros}`;
        case 'logs':
          return `${comuns} · f: filtro`;
        default:
          return comuns;
      }
    },

    openHelp() { this.showHelp = true; },
    closeHelp() { this.showHelp = false; },
    closeDetail() { Alpine.store('traffic').detailOpen = false; },

    handleGlobalKey(e) {
      // Don't capture if in input
      if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA') return;
      const t = Alpine.store('traffic');
      // Sequência "g + tecla" para trocar de seção (padrão de app de teclado).
      if (this._pendingGoto) {
        this._pendingGoto = false;
        clearTimeout(this._gotoTimer);
        const destino = { v: 'overview', t: 'traffic', h: 'history', r: 'rules',
                          l: 'logs', e: 'exposure', a: 'audit', c: 'advisor' }[e.key];
        if (destino) { e.preventDefault(); this.setView(destino); return; }
      }
      if (e.key === 'g' && !this.showHelp && !t.detailOpen) {
        this._pendingGoto = true;
        clearTimeout(this._gotoTimer);
        this._gotoTimer = setTimeout(() => { this._pendingGoto = false; }, 1200);
        return;
      }
      // Com um diálogo aberto, só Esc responde: antes 'd', 'p', '1'-'6' etc.
      // alteravam a visão por trás do modal, sem o usuário ver o efeito.
      if (this.showHelp || t.detailOpen) {
        if (e.key === 'Escape') {
          e.preventDefault();
          if (this.showHelp) { this.closeHelp(); } else { this.closeDetail(); }
        }
        return;
      }
      // Atalhos de tráfego mudavam estado em QUALQUER seção: apertar 'd' na
      // tela de Regras ligava um filtro que o operador não via, e ainda o
      // enviava ao servidor. Só valem onde o efeito é visível — Tráfego e
      // Visão geral mostram a mesma janela filtrada; as abas 1-6 só existem
      // no Tráfego.
      const emTrafego = this.view === 'traffic';
      const veTrafego = emTrafego || this.view === 'overview';
      if (!veTrafego && ['1','2','3','4','5','6','d','a','n','p','+','=','-'].includes(e.key)) return;
      if (!emTrafego && ['1','2','3','4','5','6'].includes(e.key)) return;

      switch (e.key) {
        case 'Escape':
          break;
        case '1': case '2': case '3': case '4': case '5': case '6':
          e.preventDefault();
          const modes = ['flows', 'sources', 'destinations', 'ports', 'protocols', 'apps'];
          const nextMode = modes[parseInt(e.key) - 1];
          if (nextMode === 'apps' && Alpine.store('ws').source !== 'etw') break;
          t.mode = nextMode;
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
        case 'f': {
          // Mirava sempre o filtro do Tráfego, o primeiro do documento. Em
          // Logs — que tem três filtros próprios — o foco ia para um campo
          // oculto e simplesmente não acontecia nada. Agora procura dentro da
          // seção ativa e só foca o que está visível.
          const painel = document.querySelector('#panel-' + this.view);
          const alvo = painel
            ? [...painel.querySelectorAll('input.filter-input, input[type="text"]')]
                .find(el => el.offsetParent !== null)
            : null;
          if (alvo) { e.preventDefault(); alvo.focus(); alvo.select?.(); }
          break;
        }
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
      // Substitui as dimensões do fluxo anterior. A versão condicional mantinha
      // uma porta/destino antiga quando o fluxo novo (ICMP, por exemplo) não
      // tinha aquele campo e produzia um filtro impossível.
      gf.from = d.src || d.key || null;
      gf.to = d.dst || null;
      gf.port = d.port ? String(d.port) : null;
      gf.proto = d.proto || d.protocol || null;
      this.updateFilterLabel();
      Alpine.store('traffic').detailOpen = false;
      sendViewState();
      this.setView('traffic');
    },

    explainThisFlow() {
      const d = Alpine.store('traffic').detail;
      if (!d) return;
      const msg = 'Por que o tráfego de ' + (d.src || d.key || '?') + ' para ' + hostPorta(d.dst, d.port) + '/' + (d.proto || d.protocol || '?') + ' está sendo tratado assim?';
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
          a.messages.push({ role: 'assistant', text: dd.text || '', commands: advisorCommands(dd.commands), tables: advisorTables(dd.tables), severity: dd.severity || 'info', source: dd.source || 'expert', fallbackReason: dd.fallbackReason || null, contextTools: Array.isArray(dd.contextTools) ? dd.contextTools : [], contextPrivacy: dd.contextPrivacy || null });
        }).catch(() => { a.loading = false; });
      }
      Alpine.store('traffic').detailOpen = false;
      this.setView('advisor');
    },

    historyForThisFlow() {
      Alpine.store('traffic').detailOpen = false;
      this.setView('history');
    },

    addressClassBadge(cls) { return addressClassBadge(cls); },
    formatDetailTime(info) { return formatDetailTime(info); },
    copyToClipboard(text) { copyToClipboard(text); }
  };
}

/* ---------------------------------------------------------------------------
   TRAFFIC PANEL COMPONENT
   --------------------------------------------------------------------------- */
function wufwTrafficPanel(options = {}) {
  const syncMode = options.syncMode !== false;
  return {
    mode: 'flows',
    filterInput: '',
    sortCol: 'total',
    sortDir: 'desc',
    sparkChart: null,
    areaChart: null,
    treemapChart: null,
    donutChart: null,

    init() {
      if (syncMode) {
        this.$watch('mode', () => {
          Alpine.store('traffic').mode = this.mode;
          sendViewState();
          this.$nextTick(() => this.renderCharts());
        });
        // Mão contrária: os atalhos 1-6 escrevem no store, e sem isto a aba
        // visível não mudava — pior, o servidor passava a achar que o cliente
        // estava em outra aba. A guarda de igualdade impede o laço com o $watch
        // acima.
        Alpine.effect(() => {
          const m = Alpine.store('traffic').mode;
          // A leitura de this.mode precisa acontecer fora do efeito. Quando ela
          // era rastreada aqui, um clique alterava o estado local, reexecutava o
          // efeito antes do $watch atualizar o store e a aba voltava para Fluxos.
          queueMicrotask(() => {
            if (m && m !== this.mode) this.mode = m;
          });
        });
      }
      // Render charts on traffic data changes
      Alpine.effect(() => {
        const s = Alpine.store('traffic').summary;
        if (s) this.$nextTick(() => this.renderCharts());
      });
      // As linhas visíveis trocam conforme a janela desliza. Resolver a cada
      // atualização (2s) seria uma rajada de consultas; a cada 10s acompanha
      // a tela sem pressionar o servidor, e o cache absorve a repetição.
      // document.hidden só cobre a aba do navegador: o componente é
      // instanciado 3x e as seções ficam no DOM com x-show, então as
      // instâncias de seções FECHADAS também disparavam /api/resolve. Cada
      // consulta bloqueia o laço único do servidor por até 1,2s.
      this._dnsTimer = setInterval(() => {
        if (!document.hidden && this.$root?.offsetParent !== null) this.resolverVisiveis();
      }, 10000);
      this.$nextTick(() => this.resolverVisiveis());
      // Init sparkline chart
      this.$nextTick(() => {
        this.sparkChart = makeChart(this.$refs.sparklineChart);
      });
    },
    // O componente é instanciado duas vezes (KPIs na Visão geral e a seção
    // Tráfego): sem limpar, cada troca de seção deixaria um timer vivo.
    destroy() { if (this._dnsTimer) clearInterval(this._dnsTimer); },

    get summary() { return Alpine.store('traffic').summary; },
    get etwActive() { return Alpine.store('ws').source === 'etw'; },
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
        r = r.filter(row => matchFilter(row, f, this.mode));
      }
      // Global filter
      if (gf.action || gf.port || gf.proto || gf.from || gf.to) {
        r = r.filter(row => matchFilter(row, gf, this.mode));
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
      if (t.paused) return ['Visualização pausada — a coleta e o histórico continuam em segundo plano.'];
      return ['O log pode ter alguns segundos de atraso.'];
    },

    // O KPI conta a janela inteira; a tabela lista só o que passou pelo corte
    // e pelo filtro de ruído. Sem fechar essa conta na tela, o operador vê
    // "31 eventos" sobre uma tabela que soma 12 e não sabe o que sumiu.
    get reconciliacao() {
      const s = this.summary;
      if (!s) return null;
      const listado = this.filteredRows.reduce((a, r) => a + (r.total || 0), 0);
      const ocultoRuido = Alpine.store('traffic').showNoise ? 0 : (s.noise || 0);
      const foraDoCorte = {
        flows: s.otherFlows, sources: s.otherSources, destinations: s.otherDestinations,
        ports: s.otherPorts, protocols: s.otherProtocols, apps: s.otherApps
      }[this.mode] || 0;
      const partes = [];
      if (ocultoRuido > 0) partes.push(ocultoRuido + ' de ruído oculto(s)');
      if (foraDoCorte > 0) partes.push(foraDoCorte + ' linha(s) além do top 20');
      if (this.mode === 'ports' && s.noPortCount > 0) partes.push(s.noPortCount + ' sem porta');
      // Sem nada oculto, "72 = 72 listados" é tautologia: cala a linha.
      if (partes.length === 0) return null;
      return { total: s.total, listado, texto: partes.join(' · ') };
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
      // Atualize a fonte compartilhada primeiro. Se apenas o estado local muda,
      // o efeito store -> componente ainda enxerga o valor anterior e desfaz o
      // clique antes que o $watch tenha oportunidade de publicar a nova aba.
      Alpine.store('traffic').mode = m;
      this.mode = m;
      this.resolverVisiveis();
    },

    // Resolve só o que está na tela e só nas abas de endereço. Disparado na
    // troca de aba e não a cada render: a janela desliza a cada 2s e resolver
    // no getter geraria uma rajada de consultas por segundo.
    resolverVisiveis() {
      if (!['sources', 'destinations', 'flows'].includes(this.mode)) return;
      const linhas = this.filteredRows.slice(0, 12);
      const ips = linhas.map(r => {
        if (this.mode === 'sources') return r.key || r.src;
        if (this.mode === 'destinations') return r.key || r.dst;
        return r.dst;   // fluxos: o destino é o lado que costuma ter nome
      }).filter(Boolean);
      Alpine.store('dns').resolver(ips);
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
      // A janela desliza a cada 2s: a linha pode sumir entre o render e o
      // clique. Sem guarda, o drawer abria quebrado.
      if (!row) return;
      // Linhas agregadas não são fluxos: não têm simultaneamente origem,
      // destino, porta e protocolo. Abrir o drawer com uma origem agregada,
      // por exemplo, mostrava destino vazio, "/ " e "nada escuta" como se
      // fossem fatos. Nessas abas a ação correta é detalhar a dimensão,
      // voltando a Fluxos com o filtro correspondente.
      if (this.mode !== 'flows') {
        this.drillDown(row);
        return;
      }
      const t = Alpine.store('traffic');
      t.detail = row;
      // Duas consultas no máximo, disparadas só ao abrir: é o ponto onde o
      // operador está decidindo, e onde saber de quem é o endereço importa.
      Alpine.store('dns').resolver([row.src, row.dst]);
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

    drillDown(row) {
      const t = Alpine.store('traffic');
      let filtro = '';
      switch (this.mode) {
        case 'sources': filtro = 'from ' + (row.key || row.src || ''); break;
        case 'destinations': filtro = 'to ' + (row.key || row.dst || ''); break;
        case 'ports': filtro = 'port ' + (row.port || row.key || ''); break;
        case 'protocols': filtro = 'proto ' + (row.proto || row.protocol || row.key || ''); break;
        case 'apps': {
          // O agregador entrega o caminho inteiro. O basename evita que espaços
          // de "Program Files" sejam quebrados pelo formato textual do filtro;
          // ConvertFrom-WufwLogFilterArgs já transforma o valor em *basename*.
          const app = String(row.key || row.app || row.name || '');
          filtro = 'app ' + (app.split(/[\\/]/).pop() || app);
          break;
        }
      }
      if (!filtro.trim().split(/\s+/)[1]) return;
      this.filterInput = filtro;
      t.filterInput = filtro;
      this.setMode('flows');
      sendViewState();
    },

    rowClass(row) {
      const d = row.dropped ?? row.drop ?? 0;
      const a = row.allowed ?? row.allow ?? 0;
      if (d > 0 && a > 0) return 'row-mixed';
      if (d > 0) return 'row-drop';
      if (a > 0) return 'row-allow';
      return '';
    },

    // Rótulo da TABELA: mesmo identificador do gráfico, mais o nome reverso
    // quando já resolvido. Fica fora de rowLabel() de propósito — aquele
    // alimenta também o eixo do gráfico, onde a truncagem preserva o FIM e um
    // nome longo comeria o IP inteiro. Na tabela há largura; no eixo não.
    rowLabelComNome(row) {
      const base = this.rowLabel(row);
      if (!['sources', 'destinations'].includes(this.mode)) return base;
      const n = Alpine.store('dns').nome(row.key || row.src || row.dst);
      return n ? base + '  ·  ' + n : base;
    },

    rowLabel(row) {
      switch (this.mode) {
        case 'flows':
          return (row.src || '') + ' → ' + hostPorta(row.dst, row.port) + '/' + (row.proto || '') + ' [' + (row.dir || '') + ']' + (row.service ? ' ' + row.service : '');
        case 'sources': return row.key || row.src || '';
        case 'destinations': return row.key || row.dst || '';
        case 'ports': {
          // protos ('TCP+UDP') em vez de proto: 443 carrega TCP e QUIC/UDP e
          // o rótulo antigo afirmava só o primeiro protocolo visto.
          const pr = row.protos || row.proto || '';
          return (row.port || '') + (pr ? '/' + pr : '') +
                 (row.service ? ' (' + row.service + ')' : '') +
                 (row.ratio > 0 ? ' [' + Math.round(row.ratio * 100) + '% drop]' : '');
        }
        case 'protocols': return row.proto || row.protocol || '';
        // Get-WufwLogSummary agrega aplicações pela propriedade Key.
        case 'apps': return row.key || row.app || row.name || '';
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
      // Corta pela FRENTE: o fim do rótulo (destino:porta/proto [DIR]) é o que
      // identifica o fluxo; a origem costuma se repetir linha a linha. O limite
      // fica abaixo do teto de catAxisLabel para o ECharts não truncar de novo
      // pelo fim e comer justamente o [IN]/[OUT].
      const labels = full.map(l => (l.length > 30 ? '…' + l.slice(-29) : l)).reverse();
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
        // top:0 na legenda + folga no grid: a legenda estava sendo desenhada
        // em cima do primeiro rótulo do eixo.
        legend: { data: ['Allow', 'Drop'], top: 0, ...echartsTheme().legend },
        grid: { top: 36, bottom: 10, left: 8, right: 16, containLabel: true },
        xAxis: { type: 'value', minInterval: 1, axisLabel: { hideOverlap: true, fontSize: chartFontPx() } },
        yAxis: { type: 'category', data: labels, axisLabel: catAxisLabel(this.areaChart, 240) },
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
        ...echartsThemeBase(),
        tooltip: { ...echartsThemeBase().tooltip },
        series: [{
          type: 'treemap',
          data: data,
          roam: false,
          breadcrumb: { show: false },
          label: { show: true, fontSize: chartFontPx(), color: '#fff' }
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
        ...echartsThemeBase(),
        tooltip: { trigger: 'item', ...echartsThemeBase().tooltip },
        series: [{
          type: 'pie',
          radius: ['40%', '70%'],
          data: data,
          label: { show: true, fontSize: chartFontPx() },
          emphasis: { itemStyle: { shadowBlur: 10, shadowOffsetX: 0, shadowColor: 'rgba(0,0,0,0.5)' } }
        }]
      });
    },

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
    // Perguntas de partida para quem precisa de resposta rápida e não sabe
    // como formular. Todas caem no expert system offline se não houver IA.
    sugestoes: [
      'minha configuração está segura?',
      'o que está sendo bloqueado agora?',
      'por que a porta 445 está bloqueada?',
      'quais regras temporárias estão ativas?'
    ],
    perguntar(q) { this.chatMessage = q; this.sendChat(); },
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
              commands: advisorCommands(d.commands),
              tables: advisorTables(d.tables),
              severity: d.severity || 'info',
              source: d.source || 'expert',
              fallbackReason: d.fallbackReason || null,
              contextTools: Array.isArray(d.contextTools) ? d.contextTools : [],
              contextPrivacy: d.contextPrivacy || null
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
    // Eventos de segurança do período: o servidor colapsa ticks consecutivos
    // do mesmo alerta, então cada linha é um episódio, não uma amostragem.
    get eventos() {
      return Alpine.store('history').data.alerts || [];
    },
    horaCurta(iso) {
      if (!iso) return '—';
      const d = new Date(iso);
      return isNaN(d) ? '—' : d.toLocaleString([], { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
    },
    rotuloTipo(k) {
      return { portscan: 'varredura', bruteforce: 'força bruta', newsource: 'origem nova' }[k] || (k || 'alerta');
    },
    duracao(ev) {
      if (!ev || !ev.first || !ev.last) return '—';
      const a = new Date(ev.first), b = new Date(ev.last);
      if (isNaN(a) || isNaN(b)) return '—';
      const s = Math.max(0, Math.round((b - a) / 1000));
      // Um episódio visto num tick só não durou 0s — durou "menos que a janela".
      if (s < 60) return s > 0 ? s + 's' : '< 1min';
      if (s < 3600) return Math.round(s / 60) + 'min';
      return (s / 3600).toFixed(1) + 'h';
    },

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
      const times = data.map(b => {
        try { return new Date(b.t).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' }); }
        catch { return fmtTime(b.t); }
      });
      const allows = data.map(b => b.allow ?? 0);
      const drops = data.map(b => b.drop ?? 0);
      this.timelineChart.setOption({
        ...echartsTheme(),
        tooltip: { trigger: 'axis', ...echartsTheme().tooltip },
        legend: { data: ['Allow', 'Drop'], ...echartsTheme().legend },
        grid: { top: 30, bottom: 30, left: 10, right: 10, containLabel: true },
        xAxis: { type: 'category', data: times, axisLabel: { fontSize: chartFontPx() } },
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
        tooltip: { ...echartsTheme().tooltip, formatter: p => days[p.value[1]] + ' ' + hours[p.value[0]] + ' — ' + p.value[2] + ' bloqueio(s)' },
        grid: { top: 12, bottom: 24, left: 44, right: 90, containLabel: false },
        xAxis: { type: 'category', data: hours, splitArea: { show: true },
                 axisLabel: { fontSize: chartFontPx(), interval: 2 } },
        yAxis: { type: 'category', data: days, splitArea: { show: true },
                 axisLabel: { fontSize: chartFontPx() } },
        // Escala à direita, na vertical: no rodapé ela se sobrepunha às células.
        visualMap: { min: 0, max: Math.max(...heatData.map(d => d[2]), 1), calculable: true,
          orient: 'vertical', right: 4, top: 'middle', itemWidth: 10, itemHeight: 90,
          inRange: { color: ['#1e293b', '#eab308', '#ef4444'] },
          textStyle: { color: getComputedStyle(document.documentElement).getPropertyValue('--text-muted').trim() || '#8493a8', fontSize: chartFontPx() } },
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
        xAxis: { type: 'value', axisLabel: { hideOverlap: true, fontSize: chartFontPx() } },
        yAxis: { type: 'category', data: labels, axisLabel: catAxisLabel(this.topSourcesChart, 160) },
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
        xAxis: { type: 'value', axisLabel: { hideOverlap: true, fontSize: chartFontPx() } },
        yAxis: { type: 'category', data: labels, axisLabel: catAxisLabel(this.topPortsChart, 120) },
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
    // Tira o verbo do início do texto, já exibido no selo ao lado. Comparação
    // literal em vez de RegExp: além do escape perdido, a ação vinda do estado
    // seria interpolada crua num padrão.
    textoDaRegra(r) {
      const texto = String(r?.text ?? '');
      const acao = String(r?.action ?? '');
      if (acao && texto.toLowerCase().startsWith(acao.toLowerCase() + ' ')) {
        return texto.slice(acao.length).trimStart();
      }
      return texto;
    },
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
function wufwBeaconPanel() {
  return {
    get beacons() { return Alpine.store('traffic').beacons || []; },

    intervaloLegivel(s) {
      const n = Number(s) || 0;
      if (n < 90) return Math.round(n) + 's';
      if (n < 5400) return (n / 60).toFixed(1).replace(/\.0$/, '') + 'min';
      return (n / 3600).toFixed(1).replace(/\.0$/, '') + 'h';
    },
    // O coeficiente de variação não diz nada a quem opera; a leitura sim.
    regularidade(cv) {
      const v = Number(cv);
      if (!isFinite(v)) return '—';
      if (v <= 0.02) return 'quase exata';
      if (v <= 0.08) return 'muito regular';
      return 'regular';
    },
    faixaCv(cv) {
      const v = Number(cv);
      if (!isFinite(v)) return 'baixa';
      if (v <= 0.02) return 'alta';
      if (v <= 0.08) return 'media';
      return 'baixa';
    }
  };
}

function wufwExposurePanel() {
  return {
    dados: null,
    postura: null,
    carregando: false,
    filtro: 'todos',

    get mudancas() { return this.postura?.changes || []; },
    get mudancasGraves() { return this.mudancas.filter(c => c.severity === 'critical').length; },
    get horaBase() {
      const b = this.postura?.baseline;
      if (!b) return '—';
      const d = new Date(b);
      return isNaN(d) ? '—' : d.toLocaleString([], { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
    },
    rotuloSeveridade(s) {
      return { critical: 'crítico', warning: 'atenção', info: 'informativo' }[s] || s;
    },

    init() {
      // Uma carga inicial alimenta o crachá da navegação sem o operador abrir a
      // seção — é o ponto do crachá.
      this.carregar();
      // Serviços sobem e descem; um retrato de 10 minutos atrás não serve para
      // decidir. Reamostra devagar para não pagar a enumeração o tempo todo.
      // A seção vive no DOM sob x-show: sem checar a visibilidade, a
      // reamostragem seguia rodando para uma tela nunca aberta, e cada
      // /api/exposure enumera todos os sockets TCP/UDP (mais Get-Process por
      // ponto) dentro do laço único do servidor.
      this.timer = setInterval(() => {
        if (!document.hidden && this.$root?.offsetParent !== null) this.carregar();
      }, 60000);
    },
    destroy() { if (this.timer) clearInterval(this.timer); },

    get erro() { return Alpine.store('api').errors.exposure; },
    get exposto() { return this.dados?.counts?.exposed ?? 0; },
    get protegido() { return this.dados?.counts?.protected ?? 0; },
    get local() { return this.dados?.counts?.local ?? 0; },
    get efemero() { return this.dados?.counts?.ephemeral ?? 0; },

    get visiveis() {
      const eps = this.dados?.endpoints || [];
      return this.filtro === 'todos' ? eps : eps.filter(e => e.risk === this.filtro);
    },

    get rodape() {
      if (!this.dados) return '';
      const c = this.dados.counts || {};
      const q = this.dados.generatedAt ? new Date(this.dados.generatedAt).toLocaleTimeString() : '';
      const base = `${c.total || 0} ponto(s) de escuta · ${c.exposed || 0} exposta(s) · ` +
                   `${c.protected || 0} bloqueada(s) pelo firewall · ${c.local || 0} só local` +
                   (c.ephemeral ? ` · ${c.ephemeral} socket(s) efêmero(s) de cliente, fora da contagem` : '');
      return q ? `${base} · verificado ${q}` : base;
    },

    rotuloEscopo(e) {
      if (e.scope === 'all') return 'toda a rede';
      if (e.scope === 'interface') return 'interface específica';
      if (e.scope === 'loopback') return 'só esta máquina';
      return 'indeterminado';
    },

    rotuloRisco(e) {
      if (e.risk === 'exposto') return 'EXPOSTA';
      if (e.risk === 'protegido') return 'bloqueada';
      if (e.risk === 'efemero') return 'socket de cliente';
      return 'sem alcance';
    },

    copiado: null,
    comandoDeFechamento(e) {
      if (!e || !e.port) return '';
      return 'wufw deny in to any port ' + e.port + ' proto ' + String(e.proto || '').toLowerCase();
    },
    copiarFechamento(e) {
      const cmd = this.comandoDeFechamento(e);
      if (!cmd) return;
      copyToClipboard(cmd);
      this.copiado = e.proto + ':' + e.port;
      setTimeout(() => { this.copiado = null; }, 2000);
    },

    async carregar() {
      if (this.carregando) return;
      this.carregando = true;
      try {
        const res = await fetch('/api/exposure');
        if (!res.ok) throw new Error('HTTP ' + res.status);
        const j = await res.json();
        this.dados = j.data || j;
        Alpine.store('api').errors.exposure = null;
        Alpine.store('exposure').exposed = this.dados?.counts?.exposed || 0;
        Alpine.store('exposure').loaded = true;
      } catch (e) {
        Alpine.store('api').errors.exposure = String(e.message || e);
      } finally {
        this.carregando = false;
      }
      // Diff de postura: consulta separada porque falhar aqui não pode apagar
      // a tabela de exposição que já carregou.
      try {
        const r = await fetch('/api/posture?range=24h');
        if (r.ok) this.postura = await r.json();
      } catch (e) { /* card fica no estado "sem linha de base" */ }
    }
  };
}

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
      if (!Alpine.store('status').active) return 'badge-warning';
      if (s >= 80) return 'badge-success';
      if (s >= 50) return 'badge-warning';
      return 'badge-danger';
    },

    // Com o WUFW inativo, as regras declaradas não estão em vigor: dizer
    // "Bom" ao lado de um firewall desligado convida ao erro.
    get inativo() { return !Alpine.store('status').active; },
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
      const color = this.inativo ? '#eab308' : (s >= 80 ? '#22c55e' : s >= 50 ? '#eab308' : '#ef4444');
      this.gaugeChart.setOption({
        ...echartsThemeBase(),
        series: [{
          type: 'gauge',
          min: 0, max: 100,
          progress: { show: true, width: 14, itemStyle: { color } },
          startAngle: 210, endAngle: -30,
          center: ['50%', '58%'], radius: '82%',
          // O arco de fundo estourava o contêiner de 140px e as pontas viravam
          // uma linha cinza atravessando o medidor. O arco de progresso já
          // comunica a escala; o fundo era só ruído.
          axisLine: { show: false },
          axisTick: { show: false },
          splitLine: { show: false },
          axisLabel: { show: false },
          pointer: { show: false },
          anchor: { show: false },
          title: { show: true, fontSize: 14, color: color, offsetCenter: [0, '30%'] },
          detail: { valueAnimation: true, fontSize: 28, color: color, offsetCenter: [0, '0%'], formatter: '{value}' },
          data: [{ value: s, name: this.inativo ? 'inativo' : (s >= 80 ? 'Bom' : s >= 50 ? 'Atenção' : 'Crítico') }]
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

    // A tabela vazia aqui dizia só "Nenhuma entrada de log". É justamente a tela
    // onde o operador vai procurar o log, então precisa dizer POR QUE está vazia
    // (log inacessível, filtro restritivo) em vez de deixá-lo concluir que não
    // houve tráfego. Mesma fonte de verdade dos pontos cegos do painel de tráfego.
    get emptyReasons() {
      const spots = Alpine.store('traffic')?.blindSpots;
      if (Array.isArray(spots) && spots.length > 0) return spots.map(s => 'Possível causa: ' + s);
      if (this.drops || this.allows || this.portFilter || this.protoFilter || this.fromFilter) {
        return ['O filtro ativo pode estar restritivo demais.'];
      }
      return [];
    },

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
      // Agrega por minuto. A chave é o minuto absoluto (epoch/60000), não o
      // texto "H:MM": a chave textual era ordenada com sort() lexicográfico,
      // então "10:05" vinha antes de "9:05" e o eixo saía fora de ordem sempre
      // que o log cruzava a hora 9→10 (ou o dia). O rótulo continua HH:MM.
      const counts = new Map();
      this.entries.forEach(e => {
        if (!e.ts) return;
        const d = new Date(e.ts);
        if (isNaN(d)) return;
        const minuto = Math.floor(d.getTime() / 60000);
        counts.set(minuto, (counts.get(minuto) || 0) + 1);
      });
      const minutos = [...counts.keys()].sort((a, b) => a - b);
      const keys = minutos.map(m => new Date(m * 60000)
        .toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' }));
      const vals = minutos.map(m => counts.get(m));
      this.histChart.setOption({
        ...echartsTheme(),
        tooltip: { ...echartsTheme().tooltip },
        grid: { top: 10, bottom: 20, left: 10, right: 10, containLabel: true },
        xAxis: { type: 'category', data: keys, axisLabel: { fontSize: chartFontPx(), rotate: 45 } },
        yAxis: { type: 'value' },
        series: [{ type: 'bar', data: vals, barMaxWidth: 48, itemStyle: { color: '#38bdf8' } }]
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

function advisorCommands(value) {
  return Array.isArray(value) ? value.filter(v => typeof v === 'string' && v.trim()) : [];
}

function advisorTables(value) {
  return Array.isArray(value)
    ? value.filter(v => v && Array.isArray(v.headers) && Array.isArray(v.rows))
    : [];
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
