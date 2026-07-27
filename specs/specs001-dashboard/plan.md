# Plan: specs001-dashboard

> **Feature:** `specs001-dashboard`
> **Spec:** [spec.md](./spec.md)
> **Tasks:** [tasks.md](./tasks.md)
> **Contract:** [contracts/interface-contract.md](./contracts/interface-contract.md)

## Arquitetura

O dashboard é um **subsistema opt-in** do WUFW: a CLI principal
(`wufw.ps1`) é dot-sourced normalmente; o diretório `dashboard/` só é
carregado quando o flag `--dashboard` está presente. Esta decisão preserva
o tempo de inicialização da CLI quando o dashboard não é usado e mantém
isolamento de responsabilidades.

```mermaid
flowchart TB
  subgraph "wufw.ps1 (intacto)"
    A[Initialize-WufwStore<br/>+ HistoryDir]
    B[Parser de opções<br/>+ --dashboard/--port/--no-open/--ai-endpoint]
    C[Invoke-WufwMain switch<br/>+ 'advisor' case]
    D[Show-WufwHelp<br/>+ dashboard topic]
    E[Get-WufwClosestCommand<br/>+ 'dashboard','advisor']
  end

  subgraph "dashboard/ (novo)"
    F[server.ps1<br/>HttpListener + WS]
    G[advisor.ps1<br/>advisor set/show/clear + expert + LLM]
    H[history.ps1<br/>JSONL tick + agregação]
    I[notifications.ps1<br/>NotifyIcon + cooldown + quiet hours]
  end

  subgraph "dashboard/public/ (novo)"
    J[index.html<br/>SPA shell]
    K[app.js<br/>Alpine stores + ECharts]
    L[style.css<br/>design tokens]
    M[vendor/echarts.min.js<br/>v5.x ~1MB]
    N[vendor/alpine.min.js<br/>v3.x ~15KB]
  end

  A --> F
  A --> H
  B --> F
  C --> G
  D --> A
  E --> C

  F --> K
  G --> F
  H --> F
  I --> F

  K --> J
  K --> L
  K --> M
  K --> N
```

### Threading model (server.ps1)

O servidor usa **3 runspaces** com estado compartilhado via
`[hashtable]::Synchronized(@{})`:

1. **Runspace HTTP (main):** `HttpListener` em `http://localhost:$Port/`.
   Loop síncrono de `GetContext()`. Serve arquivos estáticos, endpoints
   REST e faz upgrade WebSocket adicionando o socket à lista
   thread-safe `Clients`.
2. **Runspace Collector:** a cada 2s, lê novas entradas via
   `Read-WufwTrafficEntries` (incrementa o buffer com cap de 50000 eventos),
   computa `Summary`/`Alerts`/`TopFlows`/etc., chama
   `Add-WufwHistoryTick` e `Test-WufwAlertNotifications`, e pusha para
   todos os clientes WS conectados.
3. **Runspace Advisor (sob demanda):** criado por `POST /api/advisor/chat`,
   executa `Invoke-WufwAdvisor`, pusha resposta via WS e se autodestroi.

### Estado compartilhado

```
$script:WufwDashboardShared = [hashtable]::Synchronized(@{
    Buffer          = [List[object]]  # cap 50000
    Summary         = $null
    Alerts          = @()
    State           = $null
    Window          = 60
    Paused          = $false
    DropsOnly       = $false
    AllowsOnly      = $false
    ShowNoise       = $false
    RuntimeFilter   = $null
    Mode            = 'flows'
    KnownSources    = @{}
    Session         = @{ Started; Total; Allowed; Dropped; Lost }
    Clients         = [ArrayList]::Synchronized([ArrayList]::new())
    LogAccessible   = $true
})
```

### Tratamento de elevação

| Operação | Admin? | Sem admin |
|---|---|---|
| Ler `state.json` | Não | Funciona |
| Ler log do Defender (`%systemroot%\system32\LogFiles\Firewall\`) | **Sim** | Banner: "inacessível sem elevação" |
| `WUFW_LOG` (customizado) | Não | Funciona, banner: "log customizado em uso" |
| `Get-NetFirewallProfile -PolicyStore ActiveStore` | **Sim** | Perfis = "indisponível" |
| `Get-NetFirewallRule -PolicyStore ActiveStore` | **Sim** | Regras externas omitidas |
| ETW (`Get-WinEvent -LogName Security`) | **Sim** | Fonte desabilitada, tooltip |
| `Test-WufwDrift` | **Sim** | Drift = `null` ("não verificado") |
| `Get-WufwDeepAudit` | **Sim** | "política externa" marcada como parcial |
| History JSONL (escrita) | Não (mas `%ProgramData%\wufw` exige admin para Write) | History não grava, badge "pausado" |
| Toast notifications | Não | Funciona |

**Nunca** tentar auto-elevação (UAC prompt). Usuário decide.

### Protocolo de mensagens

Detalhado em [`interface-contract.md`](./contracts/interface-contract.md).
Resumo:

- **Server → Client:** `traffic`, `alert`, `advisor-response`, `state`,
  `blindspots`, `context`, `detail-response`, `elevation`, `hello`.
- **Client → Server:** `subscribe`, `view`, `advisor-request`, `detail`.

## Stack e Dependências

| Componente | Tecnologia | Justificativa |
|---|---|---|
| Runtime | PowerShell 7.2+ (`pwsh.exe`) | Único runtime já suportado pela CLI |
| Servidor HTTP | `System.Net.HttpListener` (.NET 6+) | Nativo, suporta WebSocket via `AcceptWebSocketAsync` |
| WebSocket | `System.Net.WebSockets.HttpListenerWebSocketContext` | Nativo, sem dependência |
| Cifra de chave | `System.Security.Cryptography.ProtectedData` (DPAPI) | Cifra por usuário sem gerenciar chave |
| Toast | `System.Windows.Forms.NotifyIcon` | Nativo .NET, zero dep |
| Estado compartilhado | `[hashtable]::Synchronized` | Padrão nativo para runspaces |
| Frontend shell | HTML5 + CSS vanilla | Sem build step |
| Reatividade | Alpine.js v3.x (~15 KB) | Mínimo, sem JSX, sem build |
| Charts | ECharts v5.x (~1 MB) | Único com treemap + sankey + heatmap offline |
| Vendor | Arquivos estáticos em `dashboard/public/vendor/` | Sem CDN em runtime |
| Persistência LLM | JSON em `%ProgramData%\wufw\advisor.json` | ACL de `state.json` |
| Persistência history | JSONL em `%ProgramData%\wufw\history/` | Append-only, append por dia |
| Persistência alerts | JSON em `%ProgramData%\wufw\alerts.json` | Mesma ACL |

## Tarefas Derivadas

Tabela completa de tarefas (com dependências, AC e paralelização) está em
[`tasks.md`](./tasks.md). Resumo:

| Onda | Tarefa | AC cobertos | Paralelizável? |
|---|---|---|---|
| 1 | T-001 Integração CLI | AC-001..003, AC-025 | Não (serial) |
| 2 | T-002 Servidor HTTP/WS | AC-010, AC-014..016, AC-021 | Sim |
| 2 | T-003 advisor set/show/clear | AC-004..006 | Sim |
| 2 | T-004 History JSONL | AC-007..008 | Sim |
| 2 | T-005 Notifications toast | AC-009 | Sim |
| 3 | T-006 Frontend | AC-001, AC-010..013 | Sim (após T-002) |
| 3 | T-007 Consultor + LLM | AC-019 | Sim (após T-002+T-003) |
| 4 | T-008 Help + testes + integrador | AC-002, AC-017, AC-018, AC-020 | Não (serial) |

## Riscos

| Risco | Impacto | Mitigação |
|---|---|---|
| `HttpListener` falhar em SKU Server sem `AcceptWebSocketAsync` | Servidor não sobe | Fallback documentado para `TcpListener` raw (não implementado nesta versão; documentado como contingência) |
| DPAPI indisponível em sessão sem user profile | `advisor set` falha | Mensagem clara instruindo login interativo |
| `NotifyIcon` falha em Server Core | Sem toast | Logar no history + badge "toast indisponível" |
| ECharts muito grande (1 MB) | Tempo de carregamento | `loading="lazy"` no script, gzip pelo `HttpListener` |
| Tailwind pré-compilado ausente de classe | Layout quebra | Fallback: classes inline no `style.css` |
| Cliente abre múltiplas instâncias | Estado inconsistente | Cada cliente recebe push independente; nenhuma sincronização entre clientes |
| Buffer enche (cap 50000) sem `[JANELA CHEIA]` visível | Usuário não sabe | Badge visível + sparkline truncada |
| LLM retorna comandos maliciosos | Execução acidental | Validação rígida com `ConvertFrom-WufwRuleTokens`; comandos inválidos removidos antes de enviar ao cliente |
| Porta em uso mas processo não identificável | UX ruim | Mensagem específica com `Get-NetTCPConnection` (best-effort) |
| Sub-agentes paralelos editam `wufw.ps1` em ramos diferentes | Merge conflict | T-001 é serial; T-002..T-005 não tocam `wufw.ps1` |
| Browser sem `WebSocket` | UI inerte | Mensagem "browser não suportado" + fallback REST polling a cada 5s |
| Sessão sem desktop interativo | Toast não aparece | Best-effort; badge no dashboard |
| Drift false negative sem elevação | Usuário pensa que está tudo OK | Banner persistente "drift não verificado sem elevação" |
| History JSONL crescendo sem rotação | Disco cheio | `Remove-WufwHistoryOld` (30 dias) chamado no boot |

## Pontos críticos e âncoras no código

| Arquivo | Região | Ação |
|---|---|---|
| `wufw.ps1:57-65` | `$script:Opt` | Adicionar `Dashboard`, `NoOpen`, `AiEndpoint` |
| `wufw.ps1:55-56` | após `$script:TemporaryTaskName` | Adicionar `$script:DashboardDir`, `HistoryDir`, `AdvisorPath`, `AlertsPath`, `DashboardPort` |
| `wufw.ps1:194-203` | `Initialize-WufwStore` | Adicionar `$script:HistoryDir` ao array de diretórios |
| `wufw.ps1:7199-7348` | `Invoke-WufwMain` switch | Adicionar caso `'advisor'` |
| `wufw.ps1:7358-7381` | Parser de opções globais | Inserir `--dashboard`, `--port`, `--no-open`, `--ai-endpoint` |
| `wufw.ps1:7397+` | Validação pós-parser | Adicionar 5 validações de flags |
| `wufw.ps1:7424` | Despacho | Adicionar branch `$script:Opt.Dashboard` |
| `wufw.ps1:7173` | `Get-WufwClosestCommand` | Adicionar `'advisor'`, `'dashboard'` |
| `install.ps1:66` | Validação pré-staging | Validar `dashboard/`, `dashboard/public/`, vendor |
| `install.ps1:106` | Cópia staging | `Copy-Item dashboard/` |
| `install.ps1:128` | Backup loop | Copiar `dashboard/` para backup |
| `install.ps1:141-144` | Manifest | `dashboardInstalled = $true` |
| `install.ps1:155` | Rollback | Restaurar `dashboard/` do backup |
| `uninstall.ps1:60+` | Verificação de porta | TcpListener probe + alerta |
| `uninstall.ps1:após-perfis` | Cleanup | Remove `history/` e `advisor.json` com `-PurgeState` |
| `integration-vm.ps1` | Etapa observabilidade | Iniciar dashboard, GET `/`, `/api/rules` |

## Verificação

### Smoke test manual (Fase 1)

```powershell
# 1. Iniciar dashboard sem browser
pwsh -NoProfile -File .\wufw.ps1 --dashboard --no-open

# 2. Verificar frontend e API interna consumida
(Invoke-WebRequest http://localhost:8420/).StatusCode          # esperado: 200
@(Invoke-RestMethod http://localhost:8420/api/rules).Count     # esperado: >= 0

# 3. Em outro terminal, gerar tráfego sintético
$env:WUFW_LOG = "$env:TEMP\wufw-test.log"
# (popular log sintético com ALLOW/DROP)

# 4. Validar WS via browser
Start-Process http://localhost:8420
# Esperado: sparkline cresce, contadores atualizam, alertas aparecem

# 5. advisor round-trip
pwsh -NoProfile -File .\wufw.ps1 advisor set --endpoint http://localhost:11434/v1 --key sk-test
pwsh -NoProfile -File .\wufw.ps1 advisor show
# Esperado: "sk-tes...****"
pwsh -NoProfile -File .\wufw.ps1 --json advisor show | ConvertFrom-Json
# Esperado: keyConfigured=$true, keyMasked='sk-tes...****', sem keyEncrypted
pwsh -NoProfile -File .\wufw.ps1 advisor clear -y

# 6. History
# Após 30s, verificar %ProgramData%\wufw\history\yyyy-MM-dd.jsonl

# 7. Porta em uso
pwsh -NoProfile -File .\wufw.ps1 --dashboard --port 8420
# Em outro terminal:
pwsh -NoProfile -File .\wufw.ps1 --dashboard --port 8420
# Esperado: exit 1, mensagem específica

# 8. Elevação
# Em terminal não elevado:
pwsh -NoProfile -File .\wufw.ps1 --dashboard --no-open
# Esperado: banner persistente, log acessível só via WUFW_LOG
```

### Testes automatizados

- `Invoke-WufwSelfTest` ganha ~13 testes (advisor DPAPI, history tick, advisor
  expert 10 intenções, server WS tipado).
- `test.ps1` ganha ~6 testes externos (advisor set/show/clear, flags
  `--dashboard`/`--port`/`--json`).

Detalhamento em [tasks.md](./tasks.md) → T-008.

### Critérios de aceite

Mapeamento completo `AC-NNN → T-NNN → verificação` está em
[`tasks.md`](./tasks.md).
