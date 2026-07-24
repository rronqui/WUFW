# Interface Contract: specs001-dashboard

> **Versão:** 0.1.0
> **Status:** DRAFT
> **Spec:** [spec.md](../spec.md)
> **Plan:** [plan.md](../plan.md)
> **Tasks:** [tasks.md](../tasks.md)

## Escopo

Este contrato define a fronteira entre o servidor PowerShell
(`dashboard/server.ps1`, `dashboard/advisor.ps1`) e o frontend
(`dashboard/public/app.js`), bem como os schemas de persistência em
`%ProgramData%\wufw\`. Cobre:

1. Endpoints REST (método + path + request + response + erros).
2. Protocolo WebSocket (mensagens tipadas server↔client).
3. Schema de `advisor.json` (config LLM persistida).
4. Schema de `alerts.json` (config de notificações).
5. Schema de linhas JSONL em `history/yyyy-MM-dd.jsonl`.
6. Headers de segurança obrigatórios em toda resposta HTTP.

Fora do escopo: esquema de `state.json` (já documentado em REFERENCE.md do
WUFW), formato do log do Defender, comportamento do `HttpListener` em si.

## Convenções

- **Datas:** ISO 8601 em UTC (`2026-07-24T18:00:00Z`).
- **Bytes:** UTF-8 sem BOM.
- **JSON:** `null` explícito para campos opcionais não presentes; **nunca**
  omitir o campo.
- **Versionamento:** SemVer. Mudança incompatível = `MAJOR+`. Campo novo
  opcional = `MINOR+`. Correção de descrição = `PATCH+`.
- **Validação:** toda request é validada antes de chegar ao handler.
  Erro de validação retorna `400` com envelope de erro padrão.

### Envelope de erro padrão

Toda resposta de erro (REST) e mensagem WS de erro usa:

```json
{
  "ok": false,
  "code": 1,
  "error": "mensagem humana em pt-BR",
  "hint": "sugestão de correção (opcional)"
}
```

Resposta de sucesso:

```json
{
  "ok": true,
  "data": { ... }
}
```

### Headers de segurança (todas as respostas)

```
Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws://localhost:*
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Cache-Control: no-store
```

`'unsafe-inline'` é necessário para Alpine (`x-data` inline) e ECharts
(injeta styles). Sem CDN externo.

## Endpoints REST

### `GET /`

Serve `public/index.html`. Status `200`, `Content-Type: text/html`.

### `GET /public/*`

Serve arquivo estático a partir de `dashboard/public/`. Mapeamento MIME:

| Extensão | Content-Type |
|---|---|
| `.html` | `text/html; charset=utf-8` |
| `.js` | `application/javascript; charset=utf-8` |
| `.css` | `text/css; charset=utf-8` |
| `.svg` | `image/svg+xml` |
| `.json` | `application/json; charset=utf-8` |
| `.ico` | `image/x-icon` |

Status `404` se arquivo não existir. Bloqueia `..` (path traversal).

### `GET /api/status`

Estado atual do firewall.

#### Response 200

```json
{
  "ok": true,
  "data": {
    "active": true,
    "defaults": {"incoming":"deny","outgoing":"allow"},
    "logging": "medium",
    "drift": false,
    "generation": 5,
    "temporary": [
      {"id":"r-abc...","expiresAt":"2026-07-24T18:30:00Z","remainingSeconds":1800}
    ],
    "elevated": true,
    "profile": {"domain":"on","private":"on","public":"on"}
  }
}
```

`drift = null` quando sem elevação (AC-014).
`elevated` reflete `Test-WufwAdmin` no momento da resposta.

#### Errors

| Código | Quando |
|---|---|
| 500 | `state.json` corrompido ou ACL negada |

### `GET /api/rules`

Lista de regras declaradas (do `state.json`).

#### Response 200

```json
{
  "ok": true,
  "data": {
    "rules": [
      {
        "id": "r-0123456789abcdef0123456789abcdef",
        "action": "allow",
        "direction": "in",
        "protocol": "tcp",
        "port": "443",
        "from": "any",
        "to": "any",
        "profile": "any",
        "text": "allow 443/tcp",
        "temporary": {"expiresAt":"2026-07-24T18:30:00Z","remainingSeconds":1800},
        "shadowed": false
      }
    ],
    "count": 1
  }
}
```

### `GET /api/doctor`

Saída de `Invoke-WufwDoctor` capturada em `$script:ResultData`.

#### Response 200

```json
{
  "ok": true,
  "data": {
    "checks": [
      {"name":"platform","level":"ok","message":"Windows 11"},
      {"name":"profiles","level":"ok","message":"todos os perfis carregados"},
      {"name":"drift","level":"warn","message":"1 regra divergente"}
    ],
    "summary": {"ok":7,"warn":1,"error":0}
  }
}
```

### `GET /api/audit`

Saída de `Get-WufwDeepAudit`.

#### Response 200

```json
{
  "ok": true,
  "data": {
    "issues": [
      {"id":"shadowed-1","level":"warn","category":"shadowed","ruleId":"r-...","message":"regra #5 completamente coberta por #3"}
    ],
    "score": 85,
    "elevated": true
  }
}
```

`elevated=false` se auditoria parcial (sem admin).

### `GET /api/logs`

Parâmetros query:

| Param | Tipo | Default | Descrição |
|---|---|---|---|
| `lines` | int | 200 | máximo de linhas |
| `drops` | bool | false | só bloqueios |
| `allows` | bool | false | só permitidos |
| `port` | string | — | filtro de porta |
| `notPort` | string | — | exclusão |
| `proto` | string | — | filtro de protocolo |
| `from` | string | — | filtro de origem |
| `to` | string | — | filtro de destino |
| `app` | string | — | filtro de aplicativo (ETW) |
| `source` | string | `file` | `file` ou `etw` |

#### Response 200

```json
{
  "ok": true,
  "data": {
    "entries": [
      {
        "ts": "2026-07-24T18:00:00Z",
        "action": "DROP",
        "direction": "IN",
        "protocol": "TCP",
        "src": "203.0.113.9",
        "srcPort": "54321",
        "dst": "10.0.0.2",
        "dstPort": "445",
        "size": 52,
        "flags": "S",
        "app": null
      }
    ],
    "filtered": 124,
    "lost": 0,
    "source": "file",
    "logAccessible": true
  }
}
```

`logAccessible=false` sem elevação; recomenda `WUFW_LOG`.

#### Errors

| Código | Quando |
|---|---|
| 400 | `source=etw` sem admin |
| 500 | Falha de leitura do log |

### `GET /api/history?range=24h|7d|30d`

#### Response 200

```json
{
  "ok": true,
  "data": {
    "range": "24h",
    "buckets": [
      {"t":"2026-07-24T17:00:00Z","total":42,"allow":38,"drop":4,"topDrops":[{"src":"203.0.113.9","port":"445","count":3}],"alerts":[]}
    ],
    "topSources": [{"key":"203.0.113.9","total":10,"allowed":2,"dropped":8}],
    "topPorts": [{"port":"445","total":8,"dropped":5}],
    "paused": false
  }
}
```

`paused=true` se escrita em `%ProgramData%\wufw\history\` falhou por ACL
(sem elevação).

#### Errors

| Código | Quando |
|---|---|
| 400 | `range` inválido (esperado: `24h`, `7d`, `30d`) |

### `GET /api/advisor/config`

Lê `advisor.json`. Nunca emite `keyEncrypted` em texto claro para o
cliente — versão do cliente usa `keyConfigured: boolean`.

#### Response 200 (configurado)

```json
{
  "ok": true,
  "data": {
    "configured": true,
    "endpoint": "http://localhost:11434/v1",
    "model": null,
    "configuredAt": "2026-07-24T17:00:00Z",
    "configuredBy": "DOMAIN\\user"
  }
}
```

#### Response 200 (não configurado)

```json
{
  "ok": true,
  "data": {
    "configured": false,
    "hint": "wufw advisor set --endpoint URL --key KEY"
  }
}
```

### `POST /api/advisor/chat`

#### Request

```json
{"message":"por que a porta 445 está bloqueada?","stream":false}
```

`stream` é opcional, ignorado nesta versão.

#### Response 200

```json
{
  "ok": true,
  "data": {
    "text": "A porta 445/TCP está bloqueada pela regra padrão `deny incoming`...",
    "commands": ["wufw allow from 192.0.2.0/24 to any port 445 proto tcp"],
    "tables": [
      {"headers":["Regra","Ação","Porta"],"rows":[["#3 deny","block","445"]]}
    ],
    "severity": "info",
    "source": "expert"
  }
}
```

Campos:

| Campo | Tipo | Descrição |
|---|---|---|
| `text` | string | Resposta em markdown leve (pt-BR) |
| `commands` | string[] | Comandos `wufw ...` validados pelo parser |
| `tables` | object[] | Tabelas markdown-like para renderização |
| `severity` | string | `info` \| `warning` \| `critical` |
| `source` | string | `expert` \| `llm` \| `expert-fallback` |

#### Errors

| Código | Quando |
|---|---|
| 400 | `message` ausente ou > 4 KB |
| 429 | Rate limit excedido (10 chamadas/min, retorna resposta expert com nota) |
| 500 | Erro inesperado (não confundir com fallback de LLM) |

### `GET /api/alerts`

Lê `alerts.json` e o estado atual.

#### Response 200

```json
{
  "ok": true,
  "data": {
    "config": {
      "version": 1,
      "notifications": {"portscan":true,"bruteforce":true,"newExternalSource":false},
      "quietHours": {"start":"23:00","end":"07:00"}
    },
    "active": [
      {"id":"alert-20260724-1800-portscan","type":"portscan","source":"203.0.113.9","text":"portscan detectado: 16 portas","evidence":16,"firstSeen":"2026-07-24T18:00:00Z","ttlSeconds":45}
    ]
  }
}
```

### `POST /api/alerts/config`

#### Request

```json
{
  "notifications": {"portscan":true,"bruteforce":true,"newExternalSource":true},
  "quietHours": {"start":"22:00","end":"08:00"}
}
```

#### Response 200

```json
{"ok":true,"data":{"saved":true}}
```

#### Errors

| Código | Quando |
|---|---|
| 400 | Schema inválido (versão não suportada, tipos errados) |

### `POST /api/view`

Atualiza estado de visualização em `$script:WufwDashboardShared`.

#### Request

```json
{
  "window": 120,
  "paused": false,
  "dropsOnly": true,
  "allowsOnly": false,
  "showNoise": false,
  "mode": "flows",
  "filter": "drops port 445 proto tcp"
}
```

`mode`: `flows` | `sources` | `destinations` | `ports` | `protocols` | `apps`.
`filter`: sintaxe CLI sem hífens. Validação client-side + servidor.

#### Response 200

```json
{"ok":true,"data":{"applied":true}}
```

### `GET /api/dashboard/health`

Liveness probe.

#### Response 200

```json
{"ok":true,"data":{"uptimeSeconds":124,"clients":2,"bufferSize":420,"elevated":true}}
```

## Protocolo WebSocket

Endpoint: `GET /ws` (upgrade via `AcceptWebSocketAsync($null)`).

**Encoding:** UTF-8, JSON em uma linha por mensagem (sem pretty-print).
**Ping/pong:** cliente envia `{"type":"ping"}` a cada 30s; servidor
responde `{"type":"pong","ts":"..."}`. Servidor desconecta após 60s sem
pong.

### Server → Client

#### `hello`

Primeira mensagem após upgrade.

```json
{"type":"hello","ts":"...","data":{"serverVersion":"0.1.0","elevated":true,"logAccessible":true,"historyPaused":false,"window":60,"supportedMessages":["traffic","alert","advisor-response","state","blindspots","context","detail-response","elevation","hello","pong"]}}
```

#### `traffic`

Push a cada 2s do coletor.

```json
{
  "type":"traffic",
  "ts":"2026-07-24T18:00:00Z",
  "data":{
    "total":42,"allow":38,"drop":4,"in":30,"out":12,"noise":15,"lost":0,
    "rate":2.1,"dropRate":0.2,"lastEventAge":3,
    "topFlows":[
      {"src":"203.0.113.9","dst":"10.0.0.2","port":"445","proto":"TCP","dir":"IN","total":5,"allowed":3,"dropped":2,"service":"SMB"}
    ],
    "topSources":[{"key":"203.0.113.9","total":10,"allowed":2,"dropped":8,"class":"internet"}],
    "topDestinations":[{"key":"10.0.0.2","total":12,"allowed":10,"dropped":2}],
    "topPorts":[{"port":"445","total":8,"dropped":5,"service":"SMB","ratio":0.625}],
    "topProtocols":[{"proto":"TCP","total":30,"ratio":0.71}],
    "topApps":[],
    "flowCount":12,"otherFlows":4,"noPortCount":2,
    "sparkline":[1,3,5,2,8,4,3,5,7,6,4,2,5,7,9,8]
  }
}
```

`topApps` é populado somente se ETW ativo. `sparkline` tem até 40 pontos.

#### `alert`

```json
{"type":"alert","ts":"...","data":{"id":"alert-...","kind":"portscan","text":"...","source":"203.0.113.9","evidence":16,"firstSeen":"...","ttlSeconds":45,"severity":"warning"}}
```

`kind`: `portscan` | `bruteforce` | `newExternalSource` | `custom`.

#### `state`

Push quando o estado do firewall muda (geração, drift, defaults, logging).

```json
{"type":"state","ts":"...","data":{"active":true,"defaults":{...},"logging":"medium","drift":false,"generation":5,"temporary":[{"id":"r-...","expiresAt":"...","remainingSeconds":300}]}}
```

#### `blindspots`

Push inicial e quando situação muda.

```json
{"type":"blindspots","ts":"...","data":["logging em 'low' registra só bloqueios","ETW inativo — apps view desabilitada"]}
```

#### `context`

Linha de contexto atualizada (visível na barra de contexto).

```json
{"type":"context","ts":"...","data":"WUFW ativo · logging medium · deny in / allow out · 2 temporária(s), próxima expira em 15m"}
```

#### `detail-response`

Resposta a `detail` enviado pelo cliente.

```json
{
  "type":"detail-response",
  "ts":"...",
  "data":{
    "srcClass":"internet","dstClass":"rede local","service":"SMB",
    "ruleText":"allow from 203.0.113.9 to any port 445 proto tcp",
    "matched":{"number":3,"text":"allow 445/tcp"},
    "listening":"svchost.exe (PID 1234)",
    "dns":"host.example.com",
    "first":"2026-07-24T15:00:01Z","last":"2026-07-24T15:00:42Z",
    "total":5,"allowed":3,"dropped":2,
    "suggestedRule":"wufw allow from 203.0.113.9 to any port 445 proto tcp",
    "miniTimeline":[1,0,1,0,2,1,0,1,1,0]
  }
}
```

`dns` é `null` quando `--resolve`/`dnsEnabled=false`.
`matched` é `null` quando nenhuma regra declarada casa.

#### `advisor-response`

Resposta a `advisor-request`.

```json
{"type":"advisor-response","ts":"...","data":{"text":"...","commands":["wufw allow ..."],"tables":[{"headers":["Col1"],"rows":[["v1"]]}],"severity":"info","source":"expert"}}
```

#### `elevation`

Notifica mudança no estado de elevação do processo.

```json
{"type":"elevation","ts":"...","data":{"elevated":true}}
```

#### `pong`

Resposta a `ping`.

```json
{"type":"pong","ts":"..."}
```

### Client → Server

#### `subscribe`

Informa quais painéis estão visíveis (otimização de payload).

```json
{"type":"subscribe","panels":["traffic","alerts","state","advisor"]}
```

#### `view`

Mesmo payload de `POST /api/view`.

```json
{"type":"view","window":120,"paused":false,"dropsOnly":true,"allowsOnly":false,"showNoise":false,"mode":"sources","filter":"drops port 445 proto tcp"}
```

#### `advisor-request`

```json
{"type":"advisor-request","message":"o que está bloqueando a porta 445?"}
```

#### `detail`

```json
{"type":"detail","row":{"src":"203.0.113.9","dst":"10.0.0.2","port":"445","proto":"TCP","dir":"IN"}}
```

#### `ping`

```json
{"type":"ping"}
```

## Schemas de persistência

### `advisor.json`

`%ProgramData%\wufw\advisor.json`. ACL: SYSTEM/Admins Write, Users Read.

```json
{
  "version": 1,
  "endpoint": "http://localhost:11434/v1",
  "keyEncrypted": "AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAA...",
  "model": null,
  "configuredAt": "2026-07-24T17:00:00Z",
  "configuredBy": "DOMAIN\\user"
}
```

| Campo | Tipo | Restrição |
|---|---|---|
| `version` | int | Sempre `1` nesta versão |
| `endpoint` | string | URL válida OpenAI-compatible (validação `[uri]::IsWellFormedUriString`) |
| `keyEncrypted` | string | Base64 do output de `ProtectedData::Protect($bytes, $null, 'CurrentUser')` |
| `model` | string\|null | Opcional; `null` significa "default do endpoint" |
| `configuredAt` | string | ISO 8601 UTC |
| `configuredBy` | string | `DOMAIN\user` ou `MACHINE\user` |

**NUNCA** expor `keyEncrypted` em resposta REST/WS. Apenas em `-Json`
via CLI para debug local.

### `alerts.json`

`%ProgramData%\wufw\alerts.json`. ACL: SYSTEM/Admins Write, Users Read.

```json
{
  "version": 1,
  "notifications": {
    "portscan": true,
    "bruteforce": true,
    "newExternalSource": false
  },
  "quietHours": {
    "start": "23:00",
    "end": "07:00"
  },
  "customRules": []
}
```

`quietHours.start`/`end` no formato `HH:MM` 24h. Se `start > end`, é
interpretado como overnight (ex.: `22:00`–`08:00`). `customRules` é
reservado para Fase 2 (T-007 expandido); em Fase 1 fica `[]`.

### `history/yyyy-MM-dd.jsonl`

`%ProgramData%\wufw\history\yyyy-MM-dd.jsonl`. Append-only, 1 linha por
tick (~300 B).

```json
{"t":"2026-07-24T18:00:00Z","total":42,"allow":38,"drop":4,"in":30,"out":12,"noise":15,"lost":0,"topDrops":[{"src":"203.0.113.9","port":"445","count":3}],"alerts":["alert-20260724-1800-portscan"]}
```

| Campo | Tipo | Descrição |
|---|---|---|
| `t` | string | ISO 8601 UTC do tick |
| `total` | int | Total de eventos na janela |
| `allow` | int | Permitidos |
| `drop` | int | Bloqueados |
| `in` | int | Direção IN |
| `out` | int | Direção OUT |
| `noise` | int | Ruído de rede local |
| `lost` | int | Eventos descartados pelo Windows |
| `topDrops` | object[] | Até 5 top drops (src/port/count) |
| `alerts` | string[] | IDs de alertas ativos no tick |

Rotação: arquivo por dia UTC. `Remove-WufwHistoryOld -KeepDays 30` remove
arquivos com mais de 30 dias (executado no boot).

## Erros transversais

| Código HTTP | Quando |
|---|---|
| 400 | Request malformado, validação falhou |
| 404 | Path desconhecido, arquivo estático ausente |
| 405 | Método não permitido |
| 413 | Payload > 1 MB |
| 429 | Rate limit no `/api/advisor/chat` (10/min) |
| 500 | Erro inesperado do servidor |
| 503 | Servidor em shutdown |

Toda resposta de erro inclui o envelope padrão (`ok: false, code, error`).

## Estados de UI

| Estado | Quando | Mensagem/comportamento |
|---|---|---|
| `connecting` | Primeira conexão WS | Skeleton shimmer nos painéis |
| `connected` | WS aberto | Conteúdo renderiza, indicador verde no header |
| `reconnecting` | WS caiu | Banner vermelho: "Conexão perdida. Reconectando em Ns..." com backoff |
| `paused` | `view.paused=true` | Badge `[PAUSADO]` em todos os painéis; buffer continua gravando |
| `dropsOnly` | `view.dropsOnly=true` | Badge `[SÓ DROPS]`; esconde linhas com `allowed>0` |
| `allowsOnly` | `view.allowsOnly=true` | Badge `[SÓ ALLOWS]`; esconde linhas com `dropped>0` |
| `windowFull` | Buffer == 50000 | Badge `[JANELA CHEIA]`; sparkline truncada |
| `filterActive` | `view.filter` não vazio | Badge `[FILTRO]` + chip com texto do filtro |
| `eventsLost` | `Summary.Lost > 0` | Banner amarelo: "o Windows descartou N evento(s) deste log" |
| `notElevated` | `Test-WufwAdmin=false` | Banner persistente no topo com comando de elevação |
| `etwUnavailable` | ETW não ativo | Tab "Aplicações" desabilitada com tooltip "requer fonte ETW" |
| `logInaccessible` | Log padrão sem permissão | Banner: "log do firewall inacessível; use WUFW_LOG ou eleve o terminal" |
| `historyPaused` | Escrita ACL negada | Badge "histórico pausado" no painel Histórico |
| `portInUse` | Startup falhou | Modal com exit 1 e comando `--port N` |
| `advisorNotConfigured` | `advisor.json` ausente | Chat do Consultor mostra: "IA não configurada — operando offline" |
| `advisorRateLimited` | 10 chamadas/min | Resposta com nota: "(limite de consultas IA atingido; usando análise offline)" |
| `advisorTimeout` | LLM > 15s | Fallback expert com nota: "(IA indisponível; análise offline)" |
| `browserTooOld` | Sem `WebSocket` | Mensagem: "browser não suportado — use Chrome/Edge/Firefox atual" |

## Changelog

| Versão | Data | Mudança |
|---|---|---|
| 0.1.0 | 2026-07-24 | Rascunho inicial: 11 endpoints REST, 10 mensagens WS server→client, 5 mensagens WS client→server, 3 schemas de persistência, 18 estados de UI. |
