# WUFW 1.2.0 — referência completa <!-- x-release-please-version -->

Esta é a referência técnica da interface pública do WUFW 1.2.0. Para uma <!-- x-release-please-version -->
introdução operacional, consulte o [README](README.md). Para ajuda no terminal,
use `wufw help`, `wufw help COMANDO` ou `wufw help all`.

Distribuição automatizada (winget/Store), assinatura Authenticode embutida e
atualização automática não fazem parte desta versão. O repositório inclui
`pack.ps1` para gerar o zip de release e `SHA256SUMS`.

## Convenções

- Exemplos `wufw ...` pressupõem instalação e um terminal novo com o `PATH`
  atualizado. Na árvore do projeto, use `pwsh -ExecutionPolicy Bypass -File
  .\wufw.ps1 ...`.
- Consultas são somente leitura. Mutações exigem PowerShell 7 elevado.
- `--dry-run` valida e compila sem gravar estado nem alterar firewall.
- Operações restritivas em RDP, SSH ou PowerShell Remoting são recusadas sem
  `--accept-lockout-risk`; essa opção não cria uma regra de acesso remoto.
- Sempre preserve console local, snapshot ou rollback temporizado antes de uma
  alteração de conectividade.

## Princípios de UX/UI da CLI

- **Divulgação progressiva:** `help` mostra a rota segura e as famílias de
  comandos; `help COMANDO` detalha uma tarefa; `help all` é a referência longa.
- **Texto autossuficiente:** cor nunca é o único indicador de estado. Defina a
  variável `NO_COLOR` (qualquer valor, inclusive vazio) para desativá-la.
- **Terminais adaptáveis:** tabelas usam a largura disponível e priorizam campos
  essenciais. O painel `monitor` exige console interativo; para pipes, arquivos
  ou CI use `log follow`, `log tail --json` ou `log summary --json`.
- **Estados explícitos:** listas vazias dizem o que não foi encontrado; regras
  declaradas continuam visíveis quando o WUFW está inativo, com aviso de que não
  afetam o tráfego.
- **Prevenção de erro:** mutações perigosas resumem o impacto e confirmam; modo
  JSON nunca abre prompt e exige `--force` quando a confirmação seria necessária.
- **Erros recuperáveis:** opções globais malformadas usam código 2; outros erros
  usam código 1, sugerem comando próximo quando possível e apontam a ajuda contextual.
- **Automação estável:** `--json` emite um único envelope, não mistura tabelas ou
  progresso e mantém mensagens, alertas, resultado e código de saída separados.
- **Feedback proporcional:** operações rápidas são concisas; operações longas
  exibem progresso somente em console interativo. Cancelamentos informam que
  nenhuma alteração foi realizada.

A matriz completa da auditoria e seus critérios de aceite está em
[`UX-REVIEW.md`](UX-REVIEW.md).

## Opções globais

As opções globais são reconhecidas em qualquer posição.

| Opção | Efeito | Observações |
|---|---|---|
| `--dry-run` | Valida e mostra o plano | Não grava estado, não arma rollback e não altera firewall |
| `--force`, `-y` | Pula confirmações comuns | Não pula a proteção de sessão remota |
| `--accept-lockout-risk` | Aceita explicitamente risco remoto | Use somente com recuperação previamente garantida |
| `--quiet` | Reduz mensagens informativas | Erros continuam visíveis |
| `--json` | Emite envelope JSON schema 1 | Implica `--quiet` |
| `--fix` | Solicita correções ao `doctor` | Inválido com qualquer outro comando |
| `--deep` | Amplia a auditoria do `doctor` | Somente leitura; inválido com outro comando |
| `--confirm-within N` | Arma rollback em `N` segundos | Intervalo 30–86400; exige `--force` |
| `--help`, `-h` | Abre ajuda geral ou contextual | `wufw status --help` equivale a `wufw help status` |
| `--version`, `-version` | Mostra `wufw 1.2.0` | `wufw version` é equivalente | <!-- x-release-please-version -->
| `--dashboard` | Abre o painel web local | Somente leitura; porta padrão 8420 |
| `--dashboard-port N` | Porta HTTP do painel | 1024–65535; só com `--dashboard` |
| `--no-open` | Não abre o browser | Só com `--dashboard` |
| `--ai-endpoint URL` | Endpoint do Consultor nesta sessão | Só com `--dashboard`; não grava `advisor.json` |

`--json` não é aceito por `self-test`, `monitor`, `log follow`, `mcp` e
`--dashboard` (teste, fluxos contínuos ou stdout reservado). A recusa ainda é
devolvida como um único envelope JSON. Para a agregação do painel em leitura
finita e automatizável, use `wufw log summary --json`.

## Índice completo de comandos

| Comando | Finalidade | Elevação/mutação |
|---|---|---|
| `enable` | Ativa regras, defaults e logging do estado | Sim; muta |
| `disable` | Desativa regras WUFW e restaura baseline | Sim; muta |
| `reload` | Recompila o estado em nova geração | Sim; muta |
| `reset` | Backup, restauração e estado inicial | Sim; muta e confirma |
| `status [verbose\|numbered]` | Estado, regras, IDs, perfis e drift | Leitura; drift completo elevado |
| `show ...` | Relatórios do estado/Windows | Leitura |
| `default ...` | Defaults incoming/outgoing/routed | Sim; muta |
| `allow`, `deny`, `reject`, `limit` | Adiciona regra | Sim; muta |
| `insert`, `prepend`, `delete` | Ordena/remove regras | Sim; muta |
| `temporary list\|extend\|revoke\|expire` | Consulta e administra expiração | List é leitura; demais mutam |
| `learn start\|status\|stop\|review\|apply\|discard` | Aprendizagem supervisionada | Coleta/revisão não alteram regras; apply muta |
| `cleanup [safe\|...]` | Remove achados declarados selecionados | Sim; muta e confirma |
| `logging ...` | Configura logging por perfil | Sim; muta |
| `app ...` | Perfis de aplicação | Leitura ou mutação |
| `doctor [--fix] [--deep]` | Diagnóstico e auditoria conservadora | Leitura; `--fix` elevado |
| `explain ...` | Explica um fluxo concreto | Leitura; externo completo elevado |
| `validate`, `diff` | Valida/compara JSON | Leitura |
| `export` | Exporta estado | Grava arquivo, não firewall |
| `apply`, `import` | Aplica estado JSON | Sim; muta |
| `snapshot ...` | Gerencia snapshots do estado | Leitura ou mutação |
| `init ...` | Visualiza/aplica template | Preview leitura; `--apply` muta |
| `suggest ...` | Sugere regras a partir de drops | Leitura; nunca aplica |
| `recovery list` | Lista rollbacks temporizados | Leitura |
| `confirm`, `rollback` | Decide recuperação pendente | Sim; muta tarefas/estado |
| `harden`, `unharden` | Desabilita/restaura Allow externos locais | Sim; muta |
| `log path`, `log tail` | Localiza/lê eventos finitos | Leitura |
| `log summary` | Agregação do painel em leitura finita (fluxos, tops, alertas) | Leitura; aceita `--json` |
| `log follow`, `monitor` | Fluxos contínuos | Leitura; ETW pode exigir elevação |
| `etw status\|enable\|disable` | Gerencia auditoria WFP | Status leitura; enable/disable mutam |
| `limit-watcher status\|install\|remove` | Administra watcher | Status leitura; demais mutam |
| `advisor set\|show\|clear` | Configura/consulta/remove o provedor LLM do Consultor | Configuração local; não altera o firewall |
| `mcp [--privacy summary\|redacted\|full-local]` | Expõe contexto somente leitura via JSON-RPC `stdio` | Leitura; não abre porta |
| `self-test` | Testa lógica pura | Não muta; não aceita JSON |
| `version` | Mostra versão | Leitura |
| `help [TÓPICO]` | Ajuda contextual (27 tópicos + `all`) | Leitura |
| `--dashboard [...]` | Painel web local (flag global, não subcomando) | Leitura; HTTP em localhost |

`help allow`, `help show`, `help snapshot`, `help uninstall`, `help dashboard` e
outros comandos são redirecionados ao tópico pertinente. `help all` é
deliberadamente longo.

## Dashboard, Consultor e MCP

O Dashboard, o Consultor e o servidor MCP compartilham a camada de contexto
somente leitura. Ela disponibiliza estado, regras, auditoria, diagnóstico,
exposição, tráfego, logs, histórico, mudanças de postura, alertas e a cobertura
da telemetria. As respostas incluem horário, geração do estado, origem dos
eventos, limitações conhecidas, indicação de truncamento e cursor de paginação.

```powershell
wufw advisor set --endpoint URL --key CHAVE --model MODELO
wufw advisor show
wufw mcp
wufw mcp --privacy summary
wufw mcp --privacy full-local
```

O MCP usa JSON-RPC por `stdio`, não abre uma porta de rede e não oferece
operações de mutação. O nível de privacidade escolhido na inicialização é um
teto: uma chamada de ferramenta não pode ampliá-lo.

- `summary`: somente contagens e agregações;
- `redacted` (padrão): pseudônimos estáveis para IPs/hosts e redução de caminhos;
- `full-local`: valores integrais para um cliente e uma LLM locais confiáveis.

Provedores externos recebem no máximo `redacted`. Valores que o próprio usuário
escreveu na pergunta podem ser revelados seletivamente para permitir diagnóstico
preciso, sem liberar os demais identificadores.

Ferramentas MCP (somente leitura): `get_status`, `list_rules`, `get_audit`,
`get_doctor`, `get_exposure`, `query_traffic`, `query_logs`, `get_history`,
`get_posture_changes`, `get_alerts`, `get_capabilities`. Recursos:
`wufw://status`, `wufw://rules`, `wufw://audit`, `wufw://doctor`,
`wufw://exposure`, `wufw://traffic`, `wufw://history/{24h|7d|30d}`,
`wufw://posture/{24h|7d|30d}`, `wufw://alerts`, `wufw://capabilities`.

O Consultor permite no máximo uma rodada de ferramentas, com até seis chamadas.
Cada chamada HTTP ao provedor tem timeout de 30 segundos; a pergunta completa
tem orçamento de 50 segundos. Assim, o uso de ferramentas não transforma dois
timeouts em uma espera acumulada sem limite. Provedores sem suporte ao formato
OpenAI de ferramentas recebem um contexto determinístico equivalente antes da
resposta. Endpoints públicos precisam usar HTTPS; HTTP é aceito apenas em
loopback ou em endereços privados locais.

No Dashboard, a consulta inteira roda em processo filho e é recolhida de forma
assíncrona pelo loop principal. O painel, seus WebSockets e o coletor continuam
responsivos durante os timeouts. O servidor limita a duas consultas simultâneas
e dez por minuto e encerra workers que excedam 65 segundos.

### API interna do Dashboard

Esta API serve ao frontend e não constitui contrato público estável.

| Método | Caminho |
|---|---|
| `GET` | `/api/rules` |
| `GET` | `/api/audit` |
| `GET` | `/api/exposure` |
| `GET` | `/api/resolve?ips=...` |
| `GET` | `/api/logs?...` |
| `GET` | `/api/history?range=24h\|7d\|30d` |
| `GET` | `/api/posture?range=24h\|7d\|30d` |
| `GET` | `/api/advisor/config` |
| `POST` | `/api/advisor/chat` |
| `GET` upgrade | `/ws` |

Estado, alertas e preferências de visualização são contratos WebSocket. Não há
rotas REST duplicadas para eles. Toda rota `/api/*`, inclusive GET, valida
`Origin` quando presente e recusa `Sec-Fetch-Site` diferente de `same-origin`
ou `none`.

## Regras

### Gramática

```text
allow|deny|reject|limit [in|out] [on INTERFACE] [log|log-all]
    [proto tcp|udp|icmp|icmpv6|esp|ah|gre]
    [from ENDEREÇO [port PORTAS]] [to ENDEREÇO [port PORTAS]]
    [app PERFIL] [profile PERFIS] [interface-type TIPO]
    [program CAMINHO] [service NOME] [comment TEXTO]
    [--expires-in DURAÇÃO | --until DATA-ISO-8601]
```

Formas simples aceitam porta (`80`, `6000:6007`, `80,443/tcp`), serviço de
`%SystemRoot%\System32\drivers\etc\services` ou perfil de aplicação.

```powershell
wufw allow 443/tcp
wufw allow from 192.168.1.0/24 to any port 22 proto tcp
wufw deny in on Ethernet to any port 445
wufw allow 443/tcp profile private,domain interface-type wired
wufw allow out to any port 443 proto tcp program 'C:\Apps\cliente.exe'
wufw allow 53/udp service Dnscache
```

Endereços aceitam IP, CIDR, máscara IPv4 contígua, faixa, `any` e palavras-chave
aceitas pelo Defender, como `LocalSubnet`. Portas aceitam `N`, `INÍCIO:FIM`,
`INÍCIO-FIM` e listas por vírgula. `iftype` é alias de `interface-type`.

`app` não combina com porta/protocolo explícitos. Portas exigem TCP/UDP.
`program` expande variáveis de ambiente e exige caminho absoluto ou `any`.
`service` é o nome curto. `limit` aceita somente entrada TCP, porta de destino e
nenhuma interface por nome.

### Ordem, IDs e remoção

```powershell
wufw insert 1 allow from 10.0.0.5 to any port 22 proto tcp
wufw prepend deny from 203.0.113.0/24
wufw delete 2
wufw delete r-0123456789abcdef0123456789abcdef
wufw delete allow 443/tcp
```

Índices mudam com inserções/remoções; IDs permanecem estáveis. O Windows não
avalia regras em ordem: o WUFW emula a primeira correspondência subtraindo
Allows anteriores de Blocks posteriores. Complemento irrepresentável falha
fechado e gera aviso.
Cada recorte tem limite de 512 fragmentos para impedir explosão combinatória;
acima disso o Block original é aplicado e um aviso é emitido.

### Regras temporárias

Qualquer regra adicionada por `allow`, `deny`, `reject`, `limit`, `insert` ou
`prepend` pode receber ciclo de vida:

```powershell
wufw allow 8080/tcp --expires-in 30m
wufw insert 1 allow 3389/tcp from 192.0.2.10 --until '2026-07-23T18:00:00-03:00'
wufw temporary list
wufw temporary extend r-ID 15m
wufw temporary revoke r-ID
wufw temporary expire
```

`--expires-in` aceita inteiro seguido de `s`, `m`, `h` ou `d`; `--until` aceita
data ISO 8601 com offset recomendado. O vencimento precisa ficar entre 30
segundos e 365 dias. Somente uma forma pode ser usada. `extend` soma a duração ao
vencimento atual — ou ao instante atual se a regra já venceu — sem ultrapassar
365 dias. `revoke` recusa regras permanentes; para essas, use `delete`.

O estado armazena `createdAt` e `expiresAt` em UTC. Uma única tarefa
`wufw-temporary-rules`, executada como SYSTEM, possui gatilhos de inicialização
e da próxima expiração, com `StartWhenAvailable`. Assim, suspensão, desligamento
ou atraso não tornam a regra permanente. Cada sincronização remove vencidas
antes de compilar; falha ao registrar a tarefa aborta a gravação e reverte a
nova geração. `temporary expire` é o worker idempotente e também pode ser
executado manualmente.

Regras semanticamente equivalentes não são duplicadas. Uma permanente existente
não recebe expiração implicitamente; uma temporária existente precisa ser
estendida ou revogada explicitamente. `status` mostra a coluna de expiração
somente quando necessária. `doctor --deep` detecta regra vencida, tarefa ausente
ou tarefa órfã. `--dry-run` calcula datas e o plano sem criar tarefa ou estado.

## Estado, ciclo ativo e relatórios

`state.json` é a fonte da verdade. Enquanto `enabled=false`, editar regras,
defaults e logging materializa regras WUFW desabilitadas e não administra os
perfis globais. `enable` salva o baseline dos campos que administrará, habilita
os perfis e aplica o estado. `disable` desativa somente artefatos WUFW e restaura
o baseline; nunca desliga globalmente o Firewall do Windows.

```powershell
wufw status
wufw status numbered
wufw status verbose
wufw --json status
```

No modo texto, `status` inativo mostra um resumo. `--json status` sempre inclui
regras, IDs, defaults, logging, IPv6, contagem de perfis e `drift` (`null` quando
não foi possível verificar com elevação).

Relatórios disponíveis:

| Relatório | Conteúdo |
|---|---|
| `show raw` | Regras WUFW efetivas e filtros básicos |
| `show added` | Comandos para recriar regras declaradas |
| `show user-rules` | Alias de `added` |
| `show listening` | Sockets TCP/UDP e processo |
| `show logging-rules` | Logging efetivo por perfil |
| `show builtins` | Regras externas ativas e origem da política |
| `show before-rules`, `show after-rules` | Aliases de compatibilidade de `builtins` |
| `show duplicates` | Duplicatas semânticas declaradas |
| `show orphaned-programs` | Caminhos absolutos declarados que não existem |
| `show orphaned-services` | Serviços declarados que não existem |
| `show shadowed` | Regras integralmente cobertas por regra anterior |

Com `--json`, `show` devolve uma lista estruturada sem tabela adicional.

## Defaults, logging e reset

```powershell
wufw default allow|deny|reject incoming|outgoing|routed
wufw logging off|low|medium|high|full
wufw reload
wufw reset
```

Direção omitida em `default` significa `incoming`; `in`/`out` são aliases.
`routed` é armazenado, mas depende de RRAS/configuração externa. Níveis:

| Nível | Bloqueados | Permitidos | Ignorados | Tamanho máximo |
|---|---:|---:|---:|---:|
| `off` | não | não | não | preservado pelo cmdlet |
| `low` | sim | não | não | 4096 KiB |
| `medium` | sim | sim | não | 8192 KiB |
| `high` | sim | sim | sim | 16384 KiB |
| `full` | sim | sim | sim | 32767 KiB |

Logging `off/low` é recusado enquanto houver regra `limit`. `reset` cria backup
em `backups`, restaura hardening e baseline, remove artefatos WUFW e volta ao
estado inicial; regras externas são preservadas.

## Schema declarativo v4

Arquivos de até 5 MiB são aceitos. Estados v1/v2/v3 são normalizados em memória;
regras sem ID recebem ID determinístico e regras antigas recebem ciclo de vida
nulo. A próxima gravação persiste v4. No máximo 10000 regras são permitidas.

```json
{
  "version": 4,
  "enabled": false,
  "ipv6": true,
  "logging": "low",
  "appDefault": "skip",
  "knownApps": [],
  "limitSeconds": 30,
  "limitHits": 6,
  "defaults": {
    "incoming": "deny",
    "outgoing": "allow",
    "routed": "deny"
  },
  "generation": 0,
  "rules": [
    {
      "id": "r-0123456789abcdef0123456789abcdef",
      "action": "allow",
      "direction": "in",
      "iface": null,
      "log": "none",
      "proto": "tcp",
      "from": "192.168.1.0/24",
      "fromPort": null,
      "to": "any",
      "toPort": "443",
      "app": null,
      "comment": "HTTPS interno",
      "profile": "private,domain",
      "interfaceType": "wired",
      "program": null,
      "service": null,
      "createdAt": "2026-07-23T12:00:00.0000000+00:00",
      "expiresAt": "2026-07-23T13:00:00.0000000+00:00"
    }
  ]
}
```

### Campos raiz

| Campo | Tipo/valores | Padrão |
|---|---|---|
| `version` | Inteiro até 4 | 4 |
| `enabled` | Booleano | `false` |
| `ipv6` | Booleano | `true` |
| `logging` | `off`, `low`, `medium`, `high`, `full` | `low` |
| `appDefault` | `skip`, `allow`, `deny`, `reject` | `skip` |
| `knownApps` | Lista de nomes | `[]` |
| `limitSeconds` | 5–3600 | 30 |
| `limitHits` | 2–1000 | 6 |
| `defaults.*` | `allow`, `deny`, `reject` | deny/allow/deny |
| `generation` | Inteiro administrado pelo WUFW | 0 |
| `rules` | Lista de regras | `[]` |

### Campos de regra

| Campo | Tipo/valores |
|---|---|
| `id` | Único; `r-` + 16–64 caracteres minúsculos alfanuméricos/hífen |
| `action` | `allow`, `deny`, `reject`, `limit` |
| `direction` | `in`, `out` |
| `iface` | Nome ou `null` |
| `log` | `none`, `log`, `log-all` |
| `proto` | Protocolo ou `null` |
| `from`, `to` | Especificação de endereço |
| `fromPort`, `toPort` | Especificação de porta ou `null` |
| `app` | Nome de perfil ou `null` |
| `comment` | Texto ou `null` |
| `profile` | `any`, `domain`, `private`, `public` ou lista |
| `interfaceType` | `any`, `wired`, `wireless`, `remoteaccess` |
| `program` | Caminho absoluto, `any` ou `null` |
| `service` | Nome curto (`A-Z`, `a-z`, dígitos, `_`, `.`, `-`) ou `null` |
| `createdAt` | Data UTC canônica ou `null`; somente para regra temporária |
| `expiresAt` | Data UTC canônica posterior a `createdAt`, ou `null` |

Campos textuais de regra têm limite de 2048 caracteres; serviço, 256. IDs devem
ser únicos. Timestamps JSON que o PowerShell materialize como `DateTime` também
são normalizados para UTC antes da validação e do digest. Use `export` para obter
um arquivo canônico, edite, depois `validate`, `diff`, `--dry-run apply` e
finalmente `--force apply`.

## Configuração e snapshots

```powershell
wufw export desejado.json
wufw validate desejado.json
wufw diff desejado.json
wufw --dry-run apply desejado.json
wufw --force apply desejado.json
wufw --force import desejado.json

wufw snapshot list
wufw snapshot create antes
wufw snapshot show antes
wufw snapshot diff antes
wufw --force snapshot restore antes
wufw --force snapshot delete antes
```

`import` é alias de `apply`. Export não sobrescreve sem `--force`. Apply de
estado ativo e restore de snapshot ativo respeitam a proteção de sessão remota.
Nomes de snapshot têm 1–64 caracteres alfanuméricos, ponto, hífen ou sublinhado.
Apply/restore usam commit por geração e gravação atômica.

## Saída JSON

```json
{
  "schemaVersion": 1,
  "tool": "wufw",
  "version": "1.2.0",
  "command": "version",
  "ok": true,
  "exitCode": 0,
  "data": { "version": "1.2.0" },
  "messages": [],
  "warnings": []
}
```

| Campo | Contrato |
|---|---|
| `schemaVersion` | Versão do envelope, atualmente 1 |
| `tool`, `version`, `command` | Identidade e comando normalizado |
| `ok` | `exitCode == 0` |
| `exitCode` | Código do processo |
| `data` | Resultado estruturado ou `null` |
| `messages[]` | `{level,message}` produzidos pelo comando |
| `warnings[]` | Alertas deduplicados |

Resultados estruturados incluem:

| Comando | Campos principais de `data` |
|---|---|
| `version` | `version` |
| `status` | `active`, `stateVersion`, perfis, `logging`, `defaults`, `ipv6`, `drift`, `rules` |
| `show` | Lista específica do relatório |
| `doctor` | `healthy`, `errors`, `warnings`, `fixed`, `deep`, `checks`, `deepAudit` |
| `explain` | `verdict`, `confidence`, `flow`, `wufw`, `external`, `note` |
| `validate` | `valid`, `path`, `digest`, `rules`, `compiledRules`, `enabled` |
| `diff`, `apply`, `import` | `changed`, `settings`, `added`, `removed`, `modified`, `unchanged` |
| `export` | `path`, `digest`, `rules` |
| `snapshot` | Lista, estado/digest ou resultado da operação |
| `init` | `template`, `applied`, `desired`, `diff` |
| `suggest` | `source`, `examined`, `drops`, `suggestions` |
| `temporary list` | `count`, `nextExpiration`, `rules[]` com tempo restante |
| `temporary extend/revoke/expire` | Mudança, ID, vencimento/remoção e pendências |
| `learn status` | Sessão, fonte, estado, janela, revisão e tempo restante |
| `learn review` | Janela, truncamento, eventos, drops, digest e sugestões |
| `learn apply` | Selecionadas, aplicadas, total de regras e `dryRun` |
| `cleanup` | Seleção, candidatos/IDs removidos, contagem antes/depois |
| `recovery` | Lista de token/expiração/comando/tarefa |
| `confirm`, `rollback` | Token e decisão/digest restaurado |
| `log path` | `source`, `paths` |
| `log tail` | `source`, `path`, contagens e `entries` |
| `log summary` | `totals` por direção (com `lost`/`noise`), `top`, `flowCount`, `topFlows`, `topSources`, `topDestinations`, `topPorts`, `topProtocols`, `topApps` e `alerts` |
| `harden` | Direções, resumo, dry-run, alteradas e falhas |
| `enable`, `disable`, `reload`, `reset` | Estado/resultados da transição, geração, regras e backup |
| `allow`, `deny`, `reject`, `limit`, `insert`, `prepend`, `delete` | Operação, mudança, número/ID e regra normalizada |
| `default`, `logging` | Configuração, valor, estado ativo e `dryRun` |
| `app` | Perfis/lista, origem, atualização e regra resultante |
| `etw` | Estado da auditoria, baseline, mudança, drift e manifesto |
| `unharden` | Direções, solicitadas, restauradas, falhas e pendências |
| `limit-watcher` | Instalação/estado, tarefa, blocos ativos e `dryRun` |

Com `--json`, uma operação que normalmente perguntaria confirmação é recusada
antes de qualquer mutação se `--force` não estiver presente. Isso evita travar
pipelines aguardando entrada invisível. Use `--dry-run` para revisar e repita com
`--force` somente depois de aceitar o plano.

Códigos: `0` sucesso; `1` erro operacional/validação; `2` opção global
malformada; `3` `doctor` encontrou erro de integridade.

## Doctor e drift

```powershell
wufw doctor
wufw --json doctor
wufw doctor --deep
wufw --json doctor --deep
wufw doctor --fix
```

Checks: `platform`, `powershell`, `netsecurity`, `elevation`, `session`,
`firewall-service`, `firewall-profiles`, `state`, `store`/`store-acl`,
`firewall-drift`, `generations`, `profile-baseline`, `hardening-recovery`,
`etw-recovery` e `timed-recovery`. Cada check tem `name`, `status`, `message`,
`fixable` e `details`; status é `ok`, `info`, `warning` ou `error`.

`--deep` acrescenta duplicatas, programas/serviços órfãos, temporárias vencidas,
coerência da tarefa de expiração, pressão de fragmentos, aprendizagem pronta,
regras integralmente sombreada e inventário de Blocks/GPO/MDM externos. A
classificação de sombra é conservadora: só aparece quando uma única regra
anterior cobre integralmente todos os fragmentos compilados e todo o ciclo de
vida da candidata; uma temporária mais curta não sombreia uma permanente.
Filtros opacos ou incertos não são marcados. Sem elevação, o inventário externo
fica explicitamente parcial. O modo é somente leitura e não implica `--fix`.

`--fix` protege a ACL, inicia `mpssvc` e recompila regras WUFW quando há drift.
Não altera regras externas, não habilita ETW, não executa hardening e não decide
recuperações pendentes. Rode `doctor` novamente após corrigir.

### Limpeza conservadora

```powershell
wufw show duplicates
wufw show orphaned-programs
wufw show orphaned-services
wufw show shadowed
wufw --dry-run cleanup safe
wufw --force cleanup safe
wufw --force cleanup shadowed
```

`cleanup safe` reúne duplicatas, referências órfãs e temporárias vencidas.
Seletores individuais são `duplicates`, `orphaned`, `expired` e `shadowed`.
Sombreadas não entram em `safe`: exigem pedido explícito porque uma regra
redundante ainda pode documentar intenção. A limpeza trabalha exclusivamente com
IDs do `state.json`; regras de terceiros, serviço, GPO e MDM nunca são alteradas.
O plano completo é devolvido em JSON e `--dry-run` nunca grava estado, tarefa ou
firewall. Sem `--dry-run`, há confirmação e uma única sincronização transacional.

## Explain

```text
wufw explain in|out proto PROTO from IP [port N] to IP [port N]
     [profile PERFIL] [program CAMINHO] [service NOME]
```

`from` e `to` exigem IP concreto. A decisão declarada usa a primeira regra que
casa ou o default. Elevado, o comando inspeciona regras externas do ActiveStore.
`verdict` é `allow`, `block` ou `indeterminate`; `confidence`, `high` ou
`partial`. Qualquer Block definitivo vence Allow. Filtros dinâmicos, programa ou
serviço não informados, GPO não enumerável e falta de elevação nunca são tratados
como permissão.

## Rollback temporizado

```powershell
wufw --force --confirm-within 120 enable
wufw recovery list
wufw confirm TOKEN
wufw rollback TOKEN
```

Antes da mutação, o estado anterior é salvo e uma tarefa `wufw-rollback-TOKEN`
é criada como SYSTEM. Sem confirmação, a tarefa restaura o estado mesmo após o
terminal fechar; `StartWhenAvailable` cobre atraso da tarefa. Se houver somente
um rollback, token pode ser omitido em `confirm`/`rollback`.

Protege mutações declarativas: enable/disable/reload/default/logging/regras,
insert/prepend/delete/app/apply/import, snapshot restore, `init --apply`,
`temporary extend/revoke`, `learn apply` e `cleanup`. Harden/unharden, ETW,
expiração automática e reset possuem mecanismos próprios e não aceitam a opção.

## Templates e sugestões

| Template | Estado produzido (sempre inicialmente inativo) |
|---|---|
| `desktop` | inbound deny, outbound allow, nenhuma regra |
| `web-server` | desktop + TCP 80/443 de entrada |
| `developer` | desktop + TCP 3000:3999 de LocalSubnet, Private/Domain |
| `rdp-safe --from X` | desktop + TCP 3389 somente da origem X |

`init` apenas mostra diff; `--apply` substitui o estado após confirmação.
`suggest` aceita filtros de log, agrupa drops em até 20 candidatos e nunca cria
regras ou habilita auditoria. A direção da sugestão segue o sentido do tráfego
observado (drop de entrada gera `allow in`; de saída, `allow out`). Em ETW, lê
no máximo 5000 eventos; `--auto-enable` é explicitamente recusado.

## Aprendizagem supervisionada

```powershell
wufw learn start --duration 15m --source file
wufw learn status
wufw learn stop
wufw learn review
wufw --dry-run learn apply 1,3
wufw --force learn apply s-ID
wufw learn discard
```

`start` registra uma janela de observação de 1 minuto a 24 horas; não cria
processo residente, não altera logging e não cria regras. A fonte padrão é
`file`. Para `--source etw`, a auditoria WFP de falhas precisa ter sido
habilitada explicitamente antes — por exemplo, `wufw etw enable failure`.
Aprendizagem nunca executa `--auto-enable`, portanto não altera uma política de
auditoria usada por outra ferramenta.

Quando a janela termina, ou depois de `stop`, `review` lê somente aquela janela.
Cada arquivo é limitado às últimas 20000 linhas; ETW consulta até 20000 eventos
5157. No máximo 100 grupos TCP/UDP são sugeridos. A regra proposta usa direção,
origem/destino e porta observados; `program` só é incluído quando o evento contém
caminho absoluto utilizável. Sugestões de entrada recebem risco `high`; de saída,
`medium`. Contagem, primeira/última ocorrência e indicação `alreadyDefined`
permanecem disponíveis para revisão.

Nada é aplicado automaticamente. `apply` exige `all`, índices separados por
vírgula ou IDs `s-...`, ignora sugestões já definidas/aplicadas, confirma a
quantidade e compromete todas as escolhidas em uma única geração. A revisão
guarda o digest do estado; qualquer alteração intermediária torna-a obsoleta e
obriga novo `review`, evitando aplicar uma decisão sobre contexto antigo.
`--dry-run` compila a seleção sem gravar. `discard` remove apenas manifesto e
revisão da sessão, nunca regras já aplicadas. Só uma sessão pode existir por vez.

## Limit

O padrão bloqueia uma origem após 6 SYN sem ACK dentro de 30 segundos e mantém
o bloqueio por `limitSeconds`. `limitHits` aceita 2–1000; `limitSeconds`, 5–3600.
O watcher SYSTEM lê `pfirewall.log`, correlaciona regra/origem/destino/portas e
eleva logging a `medium`. Ele nasce ao habilitar regras limit e é removido quando
deixa de ser necessário.

É aproximação por log, não rate limiting no kernel. Para exposição hostil,
prefira proteção do serviço, IPsec, WFP nativo ou endpoint dedicado.

## Logs, monitor e ETW/WFP

Filtros compartilhados por `log tail`, `log follow`, `log summary` e `monitor`:

| Filtro | Valores/limites |
|---|---|
| `--drops`, `--allows` | Ação |
| `in`, `out`, `--inbound`, `--outbound` | Direção |
| `--port LISTA` | 1–65535; aceita listas e faixas (`80,443,8000:8999`); compara porta de destino |
| `--not-port LISTA` | Exclui portas de destino; mesma sintaxe de `--port` |
| `--proto LISTA` | TCP, UDP, ICMP/ICMPv4, ICMPv6; aceita lista (`tcp,udp`) |
| `--from X`, `--to X` | Endereço/CIDR/faixa; aceita lista por vírgula |
| `--app PADRÃO` | Somente ETW; curinga implícito (`chrome` vira `*chrome*`) |
| `--lines N` | 1–100000; padrão 50 |
| `--window N` | 5–86400 s; padrão 60 |
| `--interval N` | 1–60 s; padrão 2 |
| `--top N` | Somente `log summary`; tamanho das listas (padrão 20); `0` = todas as linhas |
| `--source file\|etw` | `file` é padrão |
| `--auto-enable` | Somente ETW; não é aceito por `suggest` |
| `--record ARQ.jsonl` | Somente `monitor`; grava cada evento filtrado em JSON Lines |
| `--resolve` | Somente `monitor`; DNS reverso opcional no detalhe (gera consultas DNS) |

`WUFW_LOG` substitui os caminhos somente para fonte `file`, útil em testes.
Na fonte `file`, linhas `ICMP` com endereços IPv6 são normalizadas como
ICMPv6 (o `pfirewall.log` não distingue as duas famílias). Endereços IPv6 com
porta são exibidos entre colchetes (`[fe80::1]:53`). Números de protocolo IP
conhecidos são traduzidos (2=IGMP, 47=GRE, 50=ESP, 51=AH, 58=ICMPv6, 132=SCTP)
e aceitos em `--proto`; números desconhecidos aparecem crus. A classificação
de endereços reconhece 100.64.0.0/10 (RFC 6598) como `cgnat/vpn` — típico de
VPNs como Tailscale — e essa classe nunca dispara alerta de origem externa.

O painel `monitor` abre na visão de fluxos (origem → destino:porta/proto com
nome de serviço) e possui seis visões: `1` fluxos, `2` origens, `3` destinos,
`4` portas, `5` protocolos por direção, `6` aplicações (somente ETW); `s`
cicla. Cada visão lista até 20 linhas, ajustadas à altura real do console
para o rodapé e os alertas nunca serem cortados. Nenhuma visão corta
silenciosamente: o que ficou de fora aparece como "…e mais N nesta visão", e a
visão de portas declara quantos eventos sem porta (ICMP e afins) existem na
janela. Linhas só com bloqueios são vermelhas, só com permissões são verdes e
mistas são amarelas. `↑`/`↓` selecionam, `Enter` abre o detalhe do fluxo (classe do
endereço, regra declarada provável, processo escutando na porta local) e, no
detalhe, `Enter` aplica o fluxo como filtro instantâneo; `r` mostra a regra
sugerida — o monitor nunca aplica regras. `f` abre filtro em runtime com a
mesma sintaxe da CLI sem hifens (`drops port 445 proto tcp`); o filtro de
runtime afeta apenas a visão, nunca a captura da janela. `d` alterna só
bloqueios e `a` só permitidos (mutuamente exclusivos; badges `[SÓ DROPS]`/
`[SÓ ALLOWS]`), `n` exibe/oculta o ruído de rede local (multicast, broadcast e
descoberta UDP), `p` pausa, `c` limpa, `+`/`-` ajustam a janela, `w` grava um
resumo em arquivo — incluindo **todos** os fluxos da janela, sem o corte de
top-N da tela —, `h` abre a ajuda e `q` sai imprimindo o resumo da sessão.

O painel também: calcula taxa sobre o tempo decorrido real e mostra a idade do
último evento; limita o buffer da janela (com aviso `[JANELA CHEIA]`); destaca
eventos perdidos (`INFO-EVENTS-LOST`); declara pontos cegos (logging `low`/`off`,
auditoria ETW inativa) quando a tela está vazia; e emite alertas conservadores
com evidência para padrões de varredura de portas, força bruta e origem externa
nova na janela.

`log summary` produz a mesma agregação do painel em leitura finita: totais por
direção, fluxos, origens, destinos, portas, protocolos, aplicações e alertas.
A janela é relativa ao evento mais recente, útil para logs históricos. Com
`--json`, devolve tudo no envelope padrão — é o caminho para scripts e CI.
`--top N` controla o tamanho das listas (padrão 20) e `--top 0` devolve todas
as linhas: no JSON isso entrega a agregação completa de fluxos (`flowCount`
informa o total distinto), já que arquivo e automação não têm altura de tela.

ETW lê eventos Security/WFP 5156 (allow) e 5157 (block). `--source etw` é
somente leitura e nunca habilita auditoria implicitamente. `--auto-enable` é
opt-in, preserva o valor anterior em `etw-audit.json` e não restaura ao encerrar;
use `wufw etw disable`. Sem manifesto, disable recusa adivinhar; `--force etw
disable` força auditoria nenhuma e pode afetar outras ferramentas. GPO pode
prevalecer, caso em que o manifesto é mantido para nova tentativa.

## Hardening

`default deny incoming` não desabilita Allows preexistentes do Windows. Harden
consulta `ActiveStore -TracePolicyStore`, altera apenas regras Allow locais do
PersistentStore e registra intenção antes de cada mudança. GPO/MDM/serviço são
protegidos. Padrões `keep` casam `DisplayName` ou `Group` com curingas.

```powershell
wufw --dry-run harden incoming
wufw harden all keep '*Remote Desktop*'
wufw harden status
wufw --force unharden all
```

Falhas ficam em `hardening.json` para retry. Em sessão remota, harden incoming
exige `--accept-lockout-risk`.

## Perfis de aplicação

Perfis integrados incluem WWW, SSH, RDP, SMB, DNS, correio, bancos e WinRM.
Personalizados ficam em `applications.d\*.ini`:

```ini
[Meu Perfil]
title=Meu Perfil
description=Descrição opcional
ports=80,443/tcp|53/udp
```

Bloco sem protocolo cria variantes TCP e UDP. `app update [NOME] [--add-new]`
recompila referências; `--add-new` aplica `app default` somente a perfis ainda
desconhecidos. Valores de app default: skip/allow/deny/reject.

## Instalação e desinstalação

```powershell
.\install.ps1 [-InstallDir CAMINHO] [-NoPath] [-Force] [-WhatIf]
uninstall.cmd [-InstallDir CAMINHO] [-PurgeState] [-KeepFirewallRules]
              [-AcceptLockoutRisk] [-Force] [-WhatIf]
```

| Parâmetro | Script | Efeito |
|---|---|---|
| `-InstallDir` | Ambos | Destino; padrão `C:\Program Files\wufw` |
| `-NoPath` | Instalação | Não adiciona destino ao PATH da máquina |
| `-PurgeState` | Desinstalação | Apaga `%ProgramData%\wufw` após restauração |
| `-KeepFirewallRules` | Desinstalação | Mantém regras/perfis atuais; opção avançada |
| `-AcceptLockoutRisk` | Desinstalação | Aceita remoção em sessão remota |
| `-Force` | Ambos | Pula somente a confirmação |
| `-WhatIf` | Ambos | Mostra intenção sem executar |

O instalador valida parser/versão, executa self-test com ProgramData temporário,
usa staging e backup para rollback, protege ACL e não toca firewall/ETW.

A desinstalação normal restaura hardening, ETW e baseline antes de remover
artefatos próprios; qualquer restauração incompleta interrompe a operação.
`-KeepFirewallRules` não combina com `-PurgeState`, limit ativo ou rollback
temporizado. Também é recusado quando há regra temporária ou a tarefa de
expiração: manter uma regra que deveria vencer sem manter seu executor seria
inseguro. A opção deixa regras sem administrador até reinstalação.

## Arquivos e artefatos

| Caminho/objeto | Finalidade |
|---|---|
| `%ProgramData%\wufw\state.json` | Fonte da verdade |
| `profile-baseline.json` | Campos de perfil para restauração |
| `hardening.json` | Regras externas a reabilitar |
| `harden-keep.txt` | Padrões permanentes de preservação |
| `etw-audit.json` | Política de auditoria original |
| `applications.d\*.ini` | Perfis personalizados |
| `backups\state-*.json` | Backups automáticos de reset |
| `snapshots\*.json` | Snapshots nomeados |
| `recovery\TOKEN.json` | Estado de rollback temporizado |
| `learn\session.json` | Janela e estado da sessão supervisionada |
| `learn\review.json` | Sugestões, digest e IDs já aplicados |
| `history\YYYY-MM-DD.jsonl` | Ticks de tráfego do Dashboard (1/min; 30 dias) |
| `posture\YYYY-MM-DD.jsonl` | Retratos de exposição/postura |
| `advisor.json` | Endpoint/modelo e chave DPAPI do Consultor |
| `alerts.json` | Preferências de notificação e quiet hours |
| `limit\watcher.log` | Diagnóstico do limit watcher |
| tarefa `wufw-limit-watcher` | Observador SYSTEM de limit |
| tarefa `wufw-temporary-rules` | Boot/próxima expiração de regra temporária |
| tarefas `wufw-rollback-*` | Rollbacks SYSTEM |
| grupo de firewall `wufw` | Regras compiladas |
| grupo `wufw-limit` | Blocks temporários |

## Compatibilidade UFW × WUFW

| Recurso | Situação no Windows |
|---|---|
| enable/disable/status, allow/deny, defaults | Direto |
| IP/CIDR/faixa, porta, protocolo, interface, app | Direto/compilado |
| profile/interface type/program/service | Extensão nativa do Windows |
| Ordem de regras | Emulada por subtração quando representável |
| reject | Block silencioso; sem RST/ICMP unreachable |
| limit | Aproximação por log; não netfilter |
| log/log-all por regra | Metadado; logging real é por perfil |
| routed | Armazenado; efeito depende de RRAS |
| regras `ufw route ...` | Não aceitas; configure encaminhamento/RRAS externamente |
| before/after rules | Relatório de regras externas; sem cadeias equivalentes |
| GPO/MDM | Pode prevalecer ou desabilitar Local Policy Merge |

Block efetivo vence Allow. O WUFW nunca interpreta incerteza como permissão.

## Solução de problemas

| Sintoma | Ação segura |
|---|---|
| Precisa de elevação | Abra PowerShell 7 como Administrador |
| Script não assinado | Use launcher instalado ou Bypass permitido pela política; assine em ambiente corporativo |
| Drift | `doctor`, revise GPO/regras, depois `doctor --fix` ou `reload` |
| `mpssvc` parado | `doctor --fix`; se GPO impedir, trate a política |
| Baseline ativo/erro de perfis | Não apague manifesto; use disable/reset/uninstall |
| Hardening pendente | `harden status`; `--force unharden all` |
| ETW pendente | `etw status`; `etw disable`; repita se GPO prevalecer |
| Rollback pendente | `recovery list`; `confirm TOKEN` ou `rollback TOKEN` |
| Temporária vencida/tarefa ausente | `doctor --deep`; depois `temporary expire` |
| Sessão de aprendizagem ainda coletando | Aguarde ou use `learn stop`; então `learn review` |
| Revisão obsoleta | O estado mudou; execute `learn review` novamente |
| Cleanup encontrou sombra incerta | Não remove: revise manualmente; só coberturas provadas são listadas |
| Log ausente | `logging medium`; `log path` |
| ETW sem eventos | Eleve, confira `etw status`, habilite explicitamente se necessário |
| Limit sem efeito | Confirme WUFW ativo, medium+ e `limit-watcher status` |
| Estado corrompido | Preserve ProgramData, use backups/snapshot/validate; não apague recuperação |

Coleta somente leitura recomendada:

```powershell
wufw --json doctor
wufw --json doctor --deep
wufw --json status
wufw --json show raw
wufw --json temporary list
wufw --json learn status
wufw recovery list
wufw etw status
```

## Testes e alegações

| Camada | Cobertura |
|---|---|
| `self-test` | ~193 testes puros: parser, endereços, precedência, logs, ETW, IDs, schema v4, expiração/lifecycle, auditoria, aprendizagem, filtros ricos, classificação de tráfego, contexto/redação, contratos MCP e Consultor, histórico/postura/notificações |
| `test.ps1` | ~91 cenários: parser, ajuda/UX, documentação, timestamps, `log summary`/filtros, contrato JSON-RPC MCP, flags do Dashboard e CLI/dry-run/JSON isolados |
| `integration-vm.ps1` | 17 etapas destrutivas/reversíveis em VM sem rota padrão |

A integração valida instalação/atualização, ETW com restauração, escopos
nativos, IDs/JSON, configuração/snapshots, enable/disable, explain,
rollback/confirm, hardening, limit, reset, desinstalação, baseline e regra
externa sentinela, regra temporária/tarefa SYSTEM/expiração real, aprendizagem
com log sintético, observabilidade (`log summary` sintético e com eventos WFP
reais, filtros ricos, alerta de varredura e direção do `suggest`) e
auditoria/limpeza conservadora. A versão pública atual é **1.2.0** (17 etapas no
script). A última execução registrada da VM foi sobre o build **1.1.0** (16
etapas então existentes) em Windows 11 25H2 pt-BR isolado e confirmou limpeza
final; a etapa de observabilidade foi adicionada depois e ainda não possui
execução registrada. GPO/MDM reais, reboot durante rollback e queda deliberada
de RDP são testes ambientais adicionais recomendados, não alegados como
executados.

O script de integração recusa host físico e rota IPv4 padrão e exige a flag
`-IUnderstandThisChangesFirewall`. Execute somente em VM com snapshot.
