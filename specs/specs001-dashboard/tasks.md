# Tasks: specs001-dashboard

> Deriva de [`plan.md`](./plan.md). Convenções:
> - `[P]` = paralelizável dentro da onda.
> - Cada tarefa referencia ao menos um `AC-NNN` da [`spec.md`](./spec.md).
> - Ondas respeitam o grafo de dependências descrito em `plan.md`.

## Grafo de dependências

```mermaid
flowchart LR
  T001[T-001 CLI]
  T002[T-002 Server]
  T003[T-003 advisor config]
  T004[T-004 History]
  T005[T-005 Notifications]
  T006[T-006 Frontend]
  T007[T-007 Consultor + LLM]
  T008[T-008 Help + testes]

  T001 --> T002
  T001 --> T003
  T001 --> T004
  T001 --> T005
  T002 --> T006
  T002 --> T007
  T003 --> T007
  T002 --> T008
  T003 --> T008
  T004 --> T008
  T005 --> T008
  T006 --> T008
  T007 --> T008
```

## Onda 1 (serial)

| ID | Descrição | AC | Dependências | Status |
|---|---|---|---|---|
| T-001 | **Integração CLI em `wufw.ps1`** — adicionar constantes (`$script:DashboardDir`, `HistoryDir`, `AdvisorPath`, `AlertsPath`, `DashboardPort=8420`), estender `$script:Opt` (`Dashboard`, `NoOpen`, `AiEndpoint`), registrar `$script:HistoryDir` em `Initialize-WufwStore`, inserir parsing de `--dashboard`/`--port`/`--no-open`/`--ai-endpoint` no bloco switch de opções globais (linha 7361), adicionar validações pós-parser (incompatibilidade `--json`×`--dashboard`, exigência de `--dashboard` para `--port`/`--no-open`/`--ai-endpoint`, porta 1024–65535), e despachar para `Start-WufwDashboard` antes do branch `tokens.Count -eq 0`. | AC-001, AC-002, AC-003, AC-025 | — | PENDING |

## Onda 2 (paralela após T-001)

| ID | Descrição | AC | Dependências | Status |
|---|---|---|---|---|
| T-002 `[P]` | **Servidor HTTP/WebSocket (`dashboard/server.ps1`)** — implementar `Start-WufwDashboard` com 3 runspaces (HTTP, Collector, Advisor), `HttpListener` em `localhost`, routing estático, REST endpoints (`/api/status`, `/api/rules`, `/api/doctor`, `/api/audit`, `/api/logs`, `/api/history`, `/api/advisor/config`, `/api/advisor/chat`, `/api/alerts`, `/api/view`), WebSocket tipado conforme `interface-contract.md`, headers de segurança (CSP, nosniff, DENY, Referrer-Policy, no-store), bind `localhost` apenas, detecção de elevação (`Test-WufwAdmin`), blindspots, mensagens `elevation`/`blindspots`/`hello`, tratamento de porta em uso (exit 1 sem retry), graceful shutdown, e detecção de `WUFW_LOG` para modo sem elevação. | AC-010, AC-014, AC-015, AC-016, AC-021 | T-001 | PENDING |
| T-003 `[P]` | **Configuração LLM persistida (`dashboard/advisor.ps1` — parte A)** — implementar `Invoke-WufwAdvisorCommand` com subcomandos `set` (parâmetros `--endpoint URL`/`--key KEY`/`--model NOME`, validação com `[uri]::IsWellFormedUriString`, DPAPI `Protect` com scope `CurrentUser` em Base64), `show` (endpoint, key mascarada `sk-a1b2...****`, model, configuredAt; `--json` emite `{endpoint, keyConfigured, keyMasked, model, configuredAt}` sem `keyEncrypted`), `clear` (com confirmação ou `-y`). Escrita atômica (tmp + Move-Item, mesmo padrão de `Set-WufwState` linha 486). `Protect-WufwStoreAcl` após gravar. Adicionar caso `'advisor'` em `Invoke-WufwMain` (linha 7199) e `'advisor'`/`'dashboard'` em `Get-WufwClosestCommand` (linha 7173). | AC-004, AC-005, AC-006 | T-001 | PENDING |
| T-004 `[P]` | **Memória de tráfego JSONL (`dashboard/history.ps1`)** — implementar `Add-WufwHistoryTick` (append em `%ProgramData%\wufw\history\yyyy-MM-dd.jsonl` com `[IO.File]::AppendAllText` + UTF-8 sem BOM, uma linha JSON ≈300 B por tick), `Get-WufwHistory -Range 24h|7d|30d` (24h = por minuto; 7d = por hora; 30d = por dia), `Remove-WufwHistoryOld -KeepDays 30` (chamado no boot). Registra `INFO` se escrita falhar por ACL (sem admin). Adicionar `$script:HistoryDir` em `Initialize-WufwStore` (linha 194). | AC-007, AC-008 | T-001 | PENDING |
| T-005 `[P]` | **Notificações toast (`dashboard/notifications.ps1`)** — implementar `Send-WufwToastNotification` (NotifyIcon + `SystemIcons::Warning/Information`, duração 10s, guarda em `$script:WufwNotifyIcon` contra GC), `Test-WufwAlertNotifications` (compara contra `$script:WufwNotifiedAlerts`, cooldown 5min por `(tipo, source)`, respeita `quietHours` de `alerts.json`), `Get-WufwAlertConfig`/`Set-WufwAlertConfig` (`%ProgramData%\wufw\alerts.json` com `version:1`, `notifications`, `quietHours`, escrita atômica + `Protect-WufwStoreAcl`). | AC-009 | T-001 | PENDING |

## Onda 3 (paralela após T-002; T-007 também depende de T-003)

| ID | Descrição | AC | Dependências | Status |
|---|---|---|---|---|
| T-006 `[P]` | **Frontend completo (`dashboard/public/`)** — `index.html` (SPA shell com header fixo, barra de contexto, grid responsivo de painéis, drawer lateral, modal de chat), `style.css` (~800 linhas com design tokens em custom properties, dark/light themes via `[data-theme]`, scrollbars custom, micro-interações, preferências `prefers-reduced-motion`/`prefers-color-scheme`, responsividade 3/2/1 colunas), `app.js` (~3000 linhas com Alpine stores `traffic`/`status`/`advisor`/`history`/`layout`/`globalFilter`, componentes `wufwPanel`/`wufwTrafficTable`/`wufwDetailDrawer`/`wufwFilterBar`/`wufwAlertStack`/`wufwChat`/`wufwChart`, integração ECharts via wrapper, reconexão WS com backoff exponencial, 6 visões (fluxos, origens, destinos, portas, protocolos, apps), drill-down, filtro global com chips, toggles (pausa, dropsOnly, allowsOnly, showNoise), janela ajustável, sparkline, contadores clicáveis, painel de histórico (24h/7d/30d + heatmap + comparação temporal), análise de regras (cobertura/não-utilizadas/sobreposição/precedência), postura (score/checklist/inventário), logs (histograma/tabela), consultor (chat/what-if/relatórios), banner de elevação persistente, badge `[JANELA CHEIA]`, INFO-EVENTS-LOST, blindspots. Vendor: `echarts.min.js` v5.x, `alpine.min.js` v3.x. | AC-001, AC-010, AC-011, AC-012, AC-013, AC-014 | T-002 | PENDING |
| T-007 `[P]` | **Consultor expert system + LLM adapter (`dashboard/advisor.ps1` — parte B)** — implementar `Invoke-WufwAdvisor` com classificação por regex (10 intenções: explain-block, security-audit, traffic-overview, suggest-rules, find-rule, generate-report, how-to, status-report, temporary-info, generic-help), formatação markdown, validação de cada comando retornado com `ConvertFrom-WufwRuleTokens` (catch → remove), tabelas inline quando aplicável, severidade (`info`/`warning`/`critical`), fonte `"expert"`. Camada LLM opcional: carregar `advisor.json` (decifrar com DPAPI) se `--ai-endpoint` não foi passado, system prompt ~2000 tokens com referência de comandos + estado + regras + últimos alertas, POST OpenAI-compatible com timeout 15s (`CancellationTokenSource`), extrair e validar comandos com regex de whitelist, fallback para expert em timeout/erro com nota "(IA indisponível; análise offline)", rate limit 10 chamadas/min com nota "(limite atingido)". | AC-019 | T-002, T-003 | PENDING |

## Onda 4 (serial, integra tudo)

| ID | Descrição | AC | Dependências | Status |
|---|---|---|---|---|
| T-008 | **Help, closest command, installer, uninstaller, testes** — adicionar tópico `dashboard` em `Show-WufwHelp` (sumário de `wufw --dashboard`, `wufw advisor set/show/clear`, comportamento offline vs LLM, somente leitura); já em T-003 o `'advisor'` em `Get-WufwClosestCommand`. **install.ps1:** validação pré-staging de `dashboard/`, `dashboard/public/`, `dashboard/public/vendor/echarts.min.js`, `alpine.min.js`, `dashboard/public/index.html`, `app.js`, `style.css`; `Copy-Item` de `dashboard/` no staging; backup de `dashboard/` antes do commit; `Remove-Item` + `Move-Item` no commit; `dashboardInstalled = $true` no manifest; rollback restaura `dashboard/` do backup. **uninstall.ps1:** probe `TcpListener` na porta 8420 com alerta se ocupada; `-PurgeState` remove `history/` e `advisor.json` (preserva sem flag). **integration-vm.ps1:** etapa dashboard — iniciar `wufw --dashboard --no-open --port 18420` em background, aguardar porta aceitar (timeout 10s), `Invoke-RestMethod /api/status` e `/api/rules`, encerrar processo, validar que nenhum artefato de firewall foi criado. **Testes (`Invoke-WufwSelfTest`):** advisor DPAPI round-trip, advisor JSON nunca emite `key`, advisor key mascarada, expert 10 intenções, expert remove comando inválido do LLM, history tick grava JSONL válido, history leitura 24h/7d/30d, history rotação 30 dias, notifications respeita quiet hours, notifications cooldown evita spam, server WS tipado (serialização), server view state atualiza. **Testes externos (`test.ps1`):** `advisor set/show/clear` round-trip, `--dashboard --json` → erro envelope, `--port` sem `--dashboard` → erro código 2, `--dashboard --port 80` → erro (porta < 1024). | AC-002, AC-017, AC-018, AC-020 | T-002, T-003, T-004, T-005, T-006, T-007 | PENDING |

## Rastreabilidade AC → Tarefa

| AC | Tarefa(s) |
|---|---|
| AC-001 | T-001, T-006 |
| AC-002 | T-001, T-008 |
| AC-003 | T-001 |
| AC-004 | T-003 |
| AC-005 | T-003 |
| AC-006 | T-003 |
| AC-007 | T-004 |
| AC-008 | T-004 |
| AC-009 | T-005 |
| AC-010 | T-002, T-006 |
| AC-011 | T-006 |
| AC-012 | T-006 |
| AC-013 | T-006 |
| AC-014 | T-002, T-006 |
| AC-015 | T-002 |
| AC-016 | T-002 |
| AC-017 | T-008 |
| AC-018 | T-008 |
| AC-019 | T-007 |
| AC-020 | T-008 |
| AC-025 | T-001 |

## Changelog de tasks

| Data | Mudança |
|---|---|
| 2026-07-24 | Criação inicial das 8 tarefas em 4 ondas. |
