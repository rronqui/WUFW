# Spec: specs001-dashboard

> **Feature:** `specs001-dashboard`
> **Spec:** [spec.md](./spec.md)
> **Plan:** [plan.md](./plan.md)
> **Tasks:** [tasks.md](./tasks.md)
> **Contract:** [contracts/interface-contract.md](./contracts/interface-contract.md)
> **Status:** Draft
> **Autor:** spec-kit-author
> **Data:** 2026-07-24

## Contexto

O WUFW 1.1.0 é uma CLI transacional para o Windows Defender Firewall
(`wufw.ps1`, 7375 linhas) com um monitor TUI (`wufw monitor`) e dezenas de
subcomandos. O usuário final precisa de observabilidade visual em tempo real,
histórico de tráfego, alertas proativos e um consultor inteligente — tudo
acessível via browser local com `wufw --dashboard`.

A motivação é tripla:

1. **UX**: o monitor TUI é eficiente em SSH mas limitado em capacidade gráfica;
   um dashboard web habilita timeline, brush selection, drill-down em grafos
   (sankey, treemap, heatmap) e detalhamento por linha (drawer lateral).
2. **Inteligência**: o Consultor responde em linguagem natural com análise
   determinística offline (expert system) e enriquecimento opcional via LLM
   compatível com OpenAI (Ollama, LM Studio, OpenAI, Azure).
3. **Memória**: além da captura em tempo real, persistir ticks de tráfego em
   JSONL (`%ProgramData%\wufw\history\`) habilita análise histórica (24h/7d/30d)
   com comparação temporal e heatmap horário.

A implementação **não substitui** a CLI: o dashboard é somente leitura para o
firewall. Mutações continuam passando por `Invoke-WufwMain` com todas as
proteções existentes (confirmações, `--dry-run`, `--confirm-within`,
`--accept-lockout-risk`). O Consultor **sugere** comandos; nunca os executa.

## Requisitos Funcionais

- **RF-001:** `wufw --dashboard [--port N] [--no-open] [--ai-endpoint URL]`
  abre um painel web em `http://localhost:<port>/` (porta padrão 8420) com
  interface SPA, atualização ao vivo via WebSocket e zero dependências externas
  em runtime.
- **RF-002:** Servidor HTTP/WebSocket nativo (HttpListener .NET + thread
  pool/synchronized hashtable), sem dependências NuGet, npm ou módulos
  PowerShell adicionais.
- **RF-003:** Frontend estático servido pelo próprio processo: HTML, CSS, JS
  próprios + vendor local (`echarts.min.js`, `alpine.min.js`). Sem build step.
- **RF-004:** `wufw advisor set --endpoint URL --key KEY [--model NOME]`
  persiste configuração LLM em `%ProgramData%\wufw\advisor.json` com a chave
  cifrada por DPAPI (`CurrentUser`).
- **RF-005:** `wufw advisor show` exibe endpoint, chave mascarada
  (`sk-a1b2...****`), model e `configuredAt`. Em modo `--json`, **nunca**
  emite `keyEncrypted`.
- **RF-006:** `wufw advisor clear` remove `advisor.json` mediante confirmação.
- **RF-007:** Memória de tráfego grava um tick JSONL a cada 2s em
  `%ProgramData%\wufw\history\yyyy-MM-dd.jsonl`, com agregação por origem,
  porta e alertas.
- **RF-008:** `Get-WufwHistory -Range 24h|7d|30d` retorna séries agregadas
  (por minuto em 24h, por hora em 7d, por dia em 30d) para visualização.
- **RF-009:** Notificações toast Windows disparam em alertas de portscan e
  bruteforce com cooldown de 5 minutos por alerta e respeito a quiet hours
  configuráveis.
- **RF-010:** WebSocket server-push atualiza o painel de tráfego a cada 2s
  sem reload, com reconexão automática no cliente e backoff visível.
- **RF-011:** Paridade com o monitor TUI: 6 visões (fluxos, origens, destinos,
  portas, protocolos, apps), drill-down em linha, filtro global, toggles
  (pausa, só drops, só allows, ruído), janela ajustável, sparkline,
  contadores clicáveis, badges `[PAUSADO]`, `[SÓ DROPS]`, `[SÓ ALLOWS]`,
  `[FILTRO]`, `[JANELA CHEIA]`.
- **RF-012:** Drill-down em qualquer linha abre drawer lateral com classe do
  endereço, regra declarada provável, processo escutando na porta, DNS reverso
  (quando ativado), primeiro/último evento, regra sugerida copiável,
  mini-timeline e botões `Filtrar` / `Explicar` / `Histórico`.
- **RF-013:** Filtro global ativo (origem, destino, porta, proto, direção, ação,
  janela temporal) é aplicado a todos os painéis simultaneamente, exibido como
  chip no header e removível individualmente.
- **RF-014:** Gráficos de tempo real: área empilhada (allow/drop), treemap de
  portas, donut de protocolos, sankey de fluxos, sparkline de taxa, contadores
  clicáveis.
- **RF-015:** Painéis de histórico (24h/7d/30d): timeline com brush selection,
  heatmap horário (7×24), top origens/portas históricas, timeline de alertas,
  comparação temporal (hoje vs. semana anterior).
- **RF-016:** Análise de regras: lista expansível com countdown de expiração,
  cobertura por regra (stacked bar), regras não utilizadas, matriz de
  sobreposição, pressão de fragmentos, mapa de precedência.
- **RF-017:** Postura de segurança: score gauge (0–100), checklist de issues,
  inventário externo (GPO/MDM/Local), tendência de postura ao longo do tempo.
- **RF-018:** Painel de logs com histograma temporal, tabela paginada, todos
  os filtros da CLI (`--drops`, `--allows`, `--port`, `--proto`, `--from`,
  `--to`, `--app`).
- **RF-019:** Painel do Consultor com chat (bolhas user/assistant), comandos
  em `<code>` copiáveis, geração de relatório markdown/HTML, simulação
  what-if com impacto em drops reais.
- **RF-020:** Tratamento de elevação: sem admin, banner persistente instrui
  `wufw --dashboard` em terminal elevado; log acessível via env `WUFW_LOG`;
  drift = `null` ("não verificado"); ETW desabilitado; history pausado.
- **RF-021:** Headers de segurança HTTP em toda resposta:
  `Content-Security-Policy`, `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `Cache-Control: no-store`.
- **RF-022:** Porta em uso → mensagem específica
  (`ERRO: a porta N já está em uso...`), exit code 1, sem retry automático.
- **RF-023:** `install.ps1` valida presença de vendor (`echarts.min.js`,
  `alpine.min.js`) e arquivos públicos antes do staging; copia `dashboard/`
  no fluxo de instalação; manifest inclui `dashboardInstalled = $true`.
- **RF-024:** `uninstall.ps1` verifica porta em uso antes da remoção, alerta
  se houver dashboard ativo, e remove `history/` e `advisor.json`
  somente com `-PurgeState`.
- **RF-025:** Validação cruzada de flags: `--dashboard` é incompatível com
  `--json`; `--port`, `--no-open`, `--ai-endpoint` exigem `--dashboard`;
  porta válida entre 1024–65535.

## Critérios de Aceite

- **AC-001:** `wufw --dashboard` (sem elevação obrigatória) abre o browser
  padrão em `http://localhost:8420/` após o servidor estar pronto; sem
  console interativo no terminal.
- **AC-002:** `--port N` muda a porta (N ∈ [1024, 65535]); `--no-open` não
  abre browser; `--ai-endpoint URL` passa endpoint ao Consultor sem persistir
  (efêmero para a sessão).
- **AC-003:** `wufw --json --dashboard` retorna envelope de erro
  `{ok: false, code: 1, error: "--json não é suportado pelo dashboard..."}`
  com exit code 1.
- **AC-004:** `wufw advisor set --endpoint http://.../v1 --key sk-...`
  cria `%ProgramData%\wufw\advisor.json` com `keyEncrypted` DPAPI
  (Base64), valida URL com `[uri]::IsWellFormedUriString`, escrita atômica
  (tmp + Move-Item).
- **AC-005:** `wufw advisor show` imprime endpoint + chave mascarada
  (`sk-a1b2...****`); `wufw --json advisor show` produz
  `{endpoint, keyConfigured, keyMasked, model, configuredAt}` — `keyEncrypted`
  nunca aparece no JSON.
- **AC-006:** `wufw advisor clear` remove `advisor.json` mediante confirmação
  (ou `--force`/`-y`); emite aviso se o arquivo não existir.
- **AC-007:** History JSONL grava uma linha por tick (≈300 B) a cada 2s em
  `%ProgramData%\wufw\history\yyyy-MM-dd.jsonl`; arquivo rotacionado por dia.
- **AC-008:** `Get-WufwHistory -Range 24h` retorna série por minuto
  (até 1440 pontos); `-Range 7d` retorna série por hora (168 pontos);
  `-Range 30d` retorna série por dia (30 pontos).
- **AC-009:** Toast notification dispara em portscan e bruteforce com
  cooldown de 5 minutos por `(tipo, source)`; respeita `quietHours`
  configurado em `%ProgramData%\wufw\alerts.json`.
- **AC-010:** WebSocket push atualiza tráfego a cada 2s sem reload de página;
  reconexão automática com backoff exponencial visível (1s, 2s, 4s, 8s, máx 30s).
- **AC-011:** 6 visões do monitor replicadas com paridade funcional:
  fluxos, origens, destinos, portas, protocolos, apps (ETW condicional).
- **AC-012:** Click em linha de qualquer visão abre drawer lateral com:
  classe do endereço (internet/rede local/CGNAT/multicast), regra declarada
  provável (`#N texto` ou "nenhuma"), processo escutando na porta local,
  DNS reverso (quando ativado), primeiro/último há Ns, regra sugerida copiável,
  mini-timeline e botões `Filtrar este fluxo` / `Explicar` / `Histórico`.
- **AC-013:** Filtro global ativo aparece como chip no header e é aplicado
  client-side a todos os painéis; "Limpar todos" reseta; novo filtro
  atualiza todos os painéis em ≤100 ms.
- **AC-014:** Sem elevação: banner persistente no topo instrui
  `Execute em terminal elevado: wufw --dashboard`; log do firewall padrão
  é mostrado como "inacessível"; `WUFW_LOG` é respeitado; drift marcado
  como `null` ("não verificado"); ETW desabilitado na UI com tooltip;
  history não grava (badge "histórico pausado").
- **AC-015:** Toda resposta HTTP inclui os 5 headers de segurança listados
  em RF-021, valores conforme `interface-contract.md`.
- **AC-016:** Porta ocupada (`HttpListenerException` ErrorCode -eq 183 ou
  `IOException`) → mensagem específica com comando `--port N` alternativo
  e exit 1, sem fallback automático.
- **AC-017:** `install.ps1` valida `dashboard/public/vendor/echarts.min.js`
  e `dashboard/public/vendor/alpine.min.js` antes do staging; copia
  `dashboard/` no fluxo de staging + backup + commit; manifest inclui
  `dashboardInstalled = $true`; rollback restaura `dashboard/` do backup.
- **AC-018:** `uninstall.ps1` verifica porta em uso (best-effort) antes da
  remoção e alerta se houver dashboard ativo; remove `history/` e
  `advisor.json` somente com `-PurgeState`; sem `-PurgeState`, preserva
  ambos (mesma política de `state.json`).
- **AC-019:** Consultor offline responde corretamente às 10 intenções
  (explain-block, security-audit, traffic-overview, suggest-rules,
  find-rule, generate-report, how-to, status-report, temporary-info,
  generic-help) com pelo menos um comando válido em `wufw ...` por resposta
  quando aplicável; comandos inválidos são removidos antes de retornar.
- **AC-020:** `self-test` e `test.ps1` passam com os novos testes
  documentados em `plan.md` (Seção "Testes da Fase 1"); zero falhas.

## Fora de Escopo

- Mutações de firewall via dashboard (continuam via CLI).
- Bind em outras interfaces além de `localhost` (sem `--bind`, sem TLS).
- Autenticação (assume uso local single-user).
- Distribuição do dashboard via CDN, NPM ou pip.
- Persistência de filtros globais entre sessões (estado efêmero).
- Streaming de tokens LLM (resposta única).
- Multi-tenancy / RBAC / auditoria de quem clicou em quê.
- Suporte a Windows PowerShell 5.1 (somente PowerShell 7.2+).
- Suporte a Internet Explorer / browsers sem `WebSocket` nativo.
- Sincronização entre múltiplas instâncias de dashboard abertas em paralelo
  (cada uma tem seu próprio buffer).

## Referências

- Plano completo: `local://wufw-dashboard-plan.md`
- `wufw.ps1:5449-5762` — `Invoke-WufwMonitor` (referência de paridade)
- `wufw.ps1:5159-5356` — `Format-WufwMonitorScreen` (referência visual)
- `wufw.ps1:1842` — `Test-WufwDrift` (gate de elevação)
- `wufw.ps1:5423` — `Get-WufwMonitorDetailInfo` (drawer)
- `wufw.ps1:486-493` — escrita atômica em `Set-WufwState`
- `install.ps1:88-166` — staging + backup + rollback
- `uninstall.ps1:60+` — fluxo de desinstalação
- `integration-vm.ps1` — testes de integração (etapa observabilidade)
