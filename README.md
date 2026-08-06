# wufw 1.3.1 — Windows Uncomplicated Firewall <!-- x-release-please-version -->

[![Release](https://img.shields.io/github/v/release/rronqui/WUFW?include_prereleases&sort=semver)](https://github.com/rronqui/WUFW/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Front-end transacional para o Windows Defender Firewall com comandos inspirados
no `ufw`. O projeto busca compatibilidade máxima, mas não promete equivalência
impossível: o Windows não possui ordem administrativa de regras, `reject` real
nem o rate limiter do netfilter. Quando uma política não pode ser representada
com segurança, o wufw avisa e falha fechado.

> **Aviso:** alterar firewall pode cortar RDP/SSH/WinRM. Teste em VM com
> snapshot ou console local. Em sessão remota, operações restritivas exigem
> `--accept-lockout-risk` de propósito.

## Início rápido

**Requisitos:** Windows 10/11 (ou Server) com `NetSecurity`, PowerShell 7.2+
(`pwsh`), terminal **elevado** para qualquer mutação.

```powershell
# a partir do zip da release ou do clone
pwsh -File .\install.ps1
# novo terminal
wufw self-test
wufw doctor
wufw --dry-run allow 443/tcp
wufw help
```

Painel local somente leitura:

```powershell
wufw --dashboard
```

## Mapa da documentação

- Este README é o guia operacional e de segurança.
- [`REFERENCE.md`](REFERENCE.md) — comandos, opções, schemas JSON, arquivos e troubleshooting.
- [`UX-REVIEW.md`](UX-REVIEW.md) — auditoria de UX/UI da CLI e do dashboard.
- [`SECURITY.md`](SECURITY.md) — reporte responsável de vulnerabilidades.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — testes e padrão de PR.
- `wufw help` / `wufw help COMANDO` / `wufw help all` — ajuda embarcada.

## O que está fora desta versão

Assinatura Authenticode dos artefatos, publicação em winget/Store e atualização
automática **não** fazem parte do 1.2.0. O script `pack.ps1` gera o zip de
release (+ `SHA256SUMS`); assinatura de código é opcional via `-SignThumbprint`.

Os scripts deste repositório podem não estar assinados. Em ambiente corporativo,
assine `wufw.ps1`, `install.ps1`, `uninstall.ps1` e `dashboard\*.ps1` com um
certificado confiável e adapte os launchers à política de execução local.

## Requisitos

- Windows 10/11 ou Windows Server com o módulo `NetSecurity`.
- PowerShell 7.2 ou superior (`pwsh.exe`). Windows PowerShell 5.1 não é usado.
- Terminal elevado para qualquer alteração. Status, ajuda e autotestes não
  precisam de elevação, salvo leitura do log Security e, em algumas políticas,
  a consulta `wufw etw status`.
- Para mudanças de alto risco, prefira VM, snapshot ou console local.

## Instalação

### Release zip (recomendado)

1. Baixe `wufw-1.3.1.zip` e `SHA256SUMS` em <!-- x-release-please-version -->
   [Releases](https://github.com/rronqui/WUFW/releases).
2. Confira o hash (`Get-FileHash .\wufw-1.3.1.zip -Algorithm SHA256`). <!-- x-release-please-version -->
3. Extraia e, em PowerShell 7 **elevado**:

```powershell
.\install.ps1 [-InstallDir CAMINHO] [-NoPath] [-Force] [-WhatIf]
# ou, no cmd.exe:
install.cmd [os mesmos parâmetros]
```

### Clone do repositório

Em PowerShell 7 elevado, na pasta do projeto:

```powershell
.\install.ps1 [-InstallDir CAMINHO] [-NoPath] [-Force] [-WhatIf]
# ou, no cmd.exe:
install.cmd [os mesmos parâmetros]
```

O instalador:

1. valida o parser e executa `self-test` com `%ProgramData%` isolado;
2. instala em `C:\Program Files\wufw` por staging;
3. instala um launcher `wufw.cmd` que exige PowerShell 7;
4. adiciona a pasta ao `PATH` da máquina, salvo uso de `-NoPath`;
5. protege `%ProgramData%\wufw` para escrita exclusiva de SYSTEM/Administradores;
6. não habilita, desabilita ou modifica o firewall nem a auditoria ETW/WFP.

Abra um novo terminal depois da instalação.

`-InstallDir` muda o destino (padrão `C:\Program Files\wufw`), `-NoPath` não
altera o `PATH` da máquina, `-Force` pula a confirmação de atualização e
`-WhatIf` apenas descreve a operação. Nenhuma dessas opções habilita o firewall.

```powershell
wufw self-test
wufw --dry-run allow 80/tcp
wufw help all
wufw --version
# aliases equivalentes: wufw -version  |  wufw version
```

As cores são apenas reforço visual: nenhuma informação depende delas. Para
terminais monocromáticos, leitores de tela ou logs, defina `NO_COLOR` antes de
executar o comando:

```powershell
$env:NO_COLOR = '1'
wufw status
```

## Desinstalação

```powershell
uninstall.cmd [-InstallDir CAMINHO] [-PurgeState] [-KeepFirewallRules]
              [-AcceptLockoutRisk] [-Force] [-WhatIf]
# ou, de qualquer diretório:
& 'C:\Program Files\wufw\uninstall.ps1'
# preserva o estado por padrão

uninstall.cmd -PurgeState
uninstall.cmd -KeepFirewallRules
```

O desinstalador restaura primeiro o hardening, qualquer auditoria ETW/WFP e os
campos de perfil salvos antes do último `enable`; depois remove apenas regras e
tarefas pertencentes ao wufw. Políticas e regras alheias são preservadas. Durante sessão remota,
remover regras exige `-AcceptLockoutRisk`. Se uma restauração falhar, a
desinstalação para antes de apagar o manifesto de recuperação.

`-KeepFirewallRules` é uma exceção avançada: mantém também a configuração atual
dos perfis e não pode ser combinado com `-PurgeState`. As regras ficam sem o
executável administrador até que o WUFW seja reinstalado. Também é recusado
quando há regra `limit`/watcher, regra temporária/tarefa de expiração ou rollback
temporizado pendente. `-Force` pula somente a pergunta; não pula restaurações nem
verificações de segurança.

## Segurança operacional

Antes de uma mudança:

```powershell
wufw self-test
wufw doctor
wufw --dry-run COMANDO
wufw status verbose
wufw snapshot create antes-da-mudanca
```

`enable`, `default deny/reject` e `harden incoming` são recusados em RDP, SSH ou
PowerShell Remoting. Para assumir conscientemente o risco:

```powershell
wufw --accept-lockout-risk --force --confirm-within 120 enable
# depois de confirmar que a conectividade continua funcionando:
wufw confirm TOKEN
```

Esse parâmetro não cria uma exceção de acesso remoto; ele apenas confirma que o
administrador possui console local, snapshot ou outro caminho de recuperação.

## Arquitetura

- `%ProgramData%\wufw\state.json` é a fonte da verdade e mantém a ordem.
- O schema v4 atribui um ID estável e ciclo de vida opcional a cada regra; estados antigos são migrados
  em memória com IDs determinísticos e persistidos na mutação seguinte.
- `%ProgramData%\wufw\learn` guarda a sessão e a revisão supervisionadas,
  separadas do estado aplicável.
- Uma tarefa SYSTEM `wufw-temporary-rules` cobre inicialização e próxima
  expiração; atraso, suspensão ou reboot não transformam uma regra em permanente.
- `%ProgramData%\wufw\profile-baseline.json` registra, antes de cada ciclo ativo,
  somente os campos globais que o WUFW modifica; o manifesto permanece até a
  restauração ser confirmada.
- Um mutex global serializa mutações.
- Gravações usam arquivo temporário único e substituição no mesmo volume.
- Cada alteração cria uma geração nova no `PersistentStore`.
- Perfis e estado são comprometidos antes da limpeza da geração anterior.
- Falhas antes do commit removem a geração nova e restauram os perfis.
- Resíduos antigos falham fechado, são detectados por `status verbose` e podem
  ser reconciliados com `reload`.
- Drift compara nomes, quantidade, ação, direção, estado, perfil, protocolo,
  portas, endereços, interface, programa e serviço contra o `ActiveStore` efetivo.
- Dashboard, Consultor e MCP consomem a mesma camada de contexto somente leitura
  para estado, regras, auditoria, diagnóstico, exposição, tráfego, logs,
  histórico, postura, alertas e cobertura de telemetria.
- `%ProgramData%\wufw\history\` guarda ticks de tráfego (JSONL diário, 30 dias);
  `posture\` guarda retratos de exposição; `advisor.json` e `alerts.json`
  guardam configuração do Consultor e preferências de notificação.

O Windows faz `Block` explícito vencer `Allow` e não aceita ordem numérica. Para
emular “primeira regra que casar”, um bloqueio posterior tem subtraído o escopo
de permissões anteriores. Se o complemento não existir no modelo do Defender
(interface, palavra-chave ou “qualquer protocolo exceto X”), o bloqueio original
é mantido e um aviso é mostrado.

## Dashboard, Consultor e MCP

```powershell
wufw --dashboard
wufw --dashboard --dashboard-port 9090 --no-open
wufw --dashboard --ai-endpoint http://127.0.0.1:11434/v1
wufw advisor set --endpoint URL --key CHAVE --model MODELO
wufw mcp
wufw mcp --privacy summary
wufw mcp --privacy full-local
```

O Dashboard é local e somente leitura. O painel tem oito seções — Visão geral,
Tráfego, Histórico, Regras, Logs, Exposição, Auditoria e Consultor — com
navegação lateral. Status, tráfego e alertas trafegam por WebSocket; o restante
usa a API HTTP interna. Porta padrão `8420` (`1024`–`65535`); `--no-open` não
abre o browser; `--ai-endpoint` sobrescreve o endpoint do Consultor só nesta
sessão. `--dashboard-port`, `--no-open` e `--ai-endpoint` exigem `--dashboard`.

O Consultor usa ferramentas estruturadas
para buscar apenas o contexto necessário à pergunta; não recebe um despejo de
todo o log. Cada resposta informa quais categorias foram consultadas e os
resultados carregam horário, geração do estado, fonte de telemetria e pontos
cegos. Sem IA configurada, opera offline com análise determinística.

O servidor MCP usa JSON-RPC por `stdio`: não abre uma porta e não oferece
ferramentas de mutação. Recursos e ferramentas cobrem as mesmas categorias do
Dashboard, com paginação para regras, logs e histórico.

Privacidade:

- `summary`: contagens e agregações;
- `redacted` (padrão): pseudonimiza IPs, hosts e caminhos, preservando correlação;
- `full-local`: dados integrais, somente para cliente e LLM locais confiáveis.

Uma LLM externa recebe no máximo contexto `redacted`. Identificadores que o
próprio usuário já incluiu na pergunta podem permanecer visíveis naquela
consulta; os demais continuam redigidos. Cada chamada ao provedor tem timeout
de 30 segundos e a pergunta inteira possui orçamento de 50 segundos, incluindo
uma rodada de ferramentas e a resposta final. Endpoints públicos precisam usar
HTTPS; HTTP é aceito apenas em loopback ou em endereços privados locais.

No Dashboard, cada consulta do Consultor é executada por um processo isolado e
concluída de forma assíncrona. Enquanto o modelo ou uma ferramenta de contexto
está trabalhando, HTTP, WebSocket e coleta de telemetria continuam atendidos.
Há no máximo duas consultas simultâneas e dez por minuto.

A API HTTP é implementação interna do frontend, não uma API pública estável.
Sua superfície suportada é:

| Método | Caminho | Uso |
|---|---|---|
| `GET` | `/api/rules` | Regras declaradas |
| `GET` | `/api/audit` | Auditoria estrutural |
| `GET` | `/api/exposure` | Portas em escuta e exposição |
| `GET` | `/api/resolve?ips=...` | DNS reverso limitado |
| `GET` | `/api/logs?...` | Recorte paginado de eventos |
| `GET` | `/api/history?range=...` | Histórico agregado |
| `GET` | `/api/posture?range=...` | Mudanças de postura |
| `GET` | `/api/advisor/config` | Configuração não secreta do Consultor |
| `POST` | `/api/advisor/chat` | Fallback do Consultor quando o WebSocket cai |
| `GET` upgrade | `/ws` | Estado, tráfego, alertas e Consultor em tempo real |

Requisições de browser precisam ter origem local válida; `Sec-Fetch-Site`
cross-site também é recusado. Estado, alertas e preferências de visualização
trafegam pelo WebSocket e não possuem endpoints REST duplicados.

## Comandos de regras

```powershell
wufw allow 80/tcp
wufw deny 6000:6007/udp
wufw allow ssh
wufw allow "WWW Full"

wufw allow from 192.168.1.0/24 to any port 22 proto tcp
wufw deny in on Ethernet to any port 445
wufw allow out to 1.1.1.1 port 53 proto udp
wufw allow 443/tcp profile private,domain interface-type wired
wufw allow out to any port 443 proto tcp program "C:\Apps\cliente.exe"
wufw allow 53/udp service Dnscache
wufw allow 8080/tcp --expires-in 30m
wufw allow 3389/tcp from 192.0.2.10 --until "2026-07-23T18:00:00-03:00"

wufw insert 1 allow from 10.0.0.5
wufw prepend deny from 203.0.113.0/24
wufw delete 2
wufw delete r-0123456789abcdef0123456789abcdef
wufw delete allow 80/tcp
```

Endereços aceitos: IP, CIDR, máscara IPv4 contígua, faixa e palavras-chave do
Defender. Portas aceitam número, faixa com `:` ou `-` e listas por vírgula.
Ações fora de `allow`, `deny`, `reject` e `limit` são sempre rejeitadas.

Escopos adicionais mapeiam diretamente para o Defender: `profile` aceita
`any`, `domain`, `private`, `public` ou lista; `interface-type` aceita `wired`,
`wireless` e `remoteaccess`; `program` exige caminho absoluto; `service` usa o
nome curto do serviço. Complementos impossíveis nesses filtros falham fechado.

## Regras temporárias

```powershell
wufw allow 8080/tcp --expires-in 30m
wufw temporary list
wufw temporary extend r-ID 15m
wufw temporary revoke r-ID
wufw temporary expire
```

`--expires-in` aceita `s`, `m`, `h` ou `d`; `--until` aceita ISO 8601. A janela
segura é de 30 segundos a 365 dias. `createdAt`/`expiresAt` ficam em UTC no
schema v4. A tarefa SYSTEM é recalculada em cada sincronização e também executa
no boot com `StartWhenAvailable`. Regras já vencidas são removidas antes da
compilação; se a tarefa não puder ser armada, a nova geração e o estado não são
comprometidos.

Uma regra permanente equivalente nunca recebe expiração por acidente. Use
`temporary extend` ou `temporary revoke` para uma temporária existente.
`doctor --deep` confere regra vencida, tarefa ausente/órfã e próxima expiração.
Na desinstalação, `-KeepFirewallRules` é recusado enquanto houver ciclo de vida
pendente, pois manter a regra sem seu executor violaria a intenção.

## Diagnóstico e explicação

```powershell
wufw doctor
wufw --json doctor
wufw doctor --deep                  # auditoria ampliada, somente leitura
wufw doctor --fix                   # elevado; ACL, serviço e drift próprios
wufw explain out proto tcp from 10.0.0.2 port 50000 to 1.1.1.1 port 443 profile private
```

`doctor` é somente leitura, salvo `--fix`, e verifica plataforma, PowerShell,
NetSecurity, serviço, perfis efetivos, estado, ACL, gerações, drift e manifestos
de recuperação. `explain` combina a primeira regra declarada, defaults e regras
externas visíveis. Como filtros de GPO podem usar condições dinâmicas, ele retorna
`indeterminate/partial` em vez de assumir uma permissão quando não puder provar.

### Auditoria profunda e limpeza conservadora

```powershell
wufw doctor --deep
wufw show duplicates
wufw show orphaned-programs
wufw show orphaned-services
wufw show shadowed
wufw --dry-run cleanup safe
wufw --force cleanup safe
```

A auditoria profunda verifica duplicatas, caminhos/programas e serviços órfãos,
temporárias, coerência da tarefa, pressão de fragmentos, aprendizagem pendente e
política externa visível. Uma regra só é chamada de sombreada quando a cobertura
integral por regra anterior pode ser provada no escopo e no ciclo de vida; uma
temporária nunca “apaga” uma permanente que precisará sobreviver a ela.

`cleanup safe` remove somente duplicatas, órfãs e vencidas do `state.json`.
`shadowed` exige seleção explícita. O comando nunca remove regras externas, de
serviço, GPO ou MDM. Use `--dry-run` para revisar os IDs e, se a mudança afetar
conectividade remota, combine a aplicação com `--confirm-within`.

## Configuração declarativa e snapshots

```powershell
wufw export desejado.json
wufw validate desejado.json
wufw diff desejado.json
wufw --dry-run apply desejado.json
wufw --force apply desejado.json       # import é sinônimo

wufw snapshot create antes
wufw snapshot list
wufw snapshot diff antes
wufw --force snapshot restore antes
```

Arquivos acima de 5 MiB e estados inválidos são recusados antes de qualquer
alteração. `apply` e `snapshot restore` usam o mesmo commit transacional por
geração. Snapshots ficam em `%ProgramData%\wufw\snapshots`. O schema v4 completo,
com exemplo pronto para edição, está em [`REFERENCE.md`](REFERENCE.md#schema-declarativo-v4).

## Rollback temporizado

```powershell
wufw --force --confirm-within 120 default deny outgoing
wufw recovery list
wufw confirm TOKEN      # mantém a alteração
wufw rollback TOKEN     # restaura agora
```

Antes da mutação, o WUFW salva o estado e arma uma tarefa SYSTEM. Se não houver
confirmação, ela restaura o estado anterior mesmo que o terminal feche. A opção
aceita 30 a 86400 segundos, exige `--force` e protege somente mutações
declarativas, incluindo `temporary extend/revoke`, `learn apply` e `cleanup`;
hardening e ETW mantêm seus manifestos próprios.

## Templates e sugestões observacionais

```powershell
wufw init desktop
wufw init web-server
wufw init developer
wufw init rdp-safe --from 192.168.1.0/24
wufw init desktop --apply

wufw suggest --source file --lines 500
wufw suggest --source etw --lines 500
```

`init` mostra o diff e só substitui o estado com `--apply`; o template permanece
inativo até um `enable` separado. `suggest` agrega bloqueios e propõe texto de
regra, mas nunca aplica nada nem habilita auditoria automaticamente.

| Template | Conteúdo inicial |
|---|---|
| `desktop` | inbound deny, outbound allow, nenhuma regra |
| `web-server` | desktop + TCP 80 e 443 de entrada |
| `developer` | desktop + TCP 3000:3999 de `LocalSubnet`, Private/Domain |
| `rdp-safe` | desktop + TCP 3389 somente da origem de `--from` |

### Aprendizagem supervisionada

```powershell
wufw learn start --duration 15m --source file
wufw learn status
wufw learn stop
wufw learn review
wufw --dry-run learn apply 1,3
wufw --force learn apply s-ID
wufw learn discard
```

A sessão apenas delimita uma janela de 1 minuto a 24 horas; não há daemon, não
há alteração de logging e nenhuma regra nasce automaticamente. Em `--source
etw`, a auditoria WFP de falhas precisa estar habilitada explicitamente antes.
O WUFW nunca a habilita em nome do aprendizado.

`review` lê somente a janela, limita a captura a 20000 eventos e produz até 100
sugestões TCP/UDP mínimas. Entrada recebe risco alto; saída, médio. Programa só
é anexado quando o evento comprova um caminho absoluto. A revisão guarda o
digest do estado: se outra mudança ocorrer, `learn apply` recusa a seleção e
exige nova revisão. `apply` requer índices/IDs explícitos, confirmação e uma
única geração; `--dry-run` é o caminho recomendado. `discard` remove a sessão e
a revisão, não regras já aplicadas.

## Saída JSON e códigos

`--json` emite um único envelope com `schemaVersion`, `ok`, `exitCode`, `data`,
`messages` e `warnings`. Códigos estáveis: `0` sucesso, `1` erro operacional ou
de validação, `2` opção global malformada e `3` erro de integridade em `doctor`.

`self-test`, `monitor`, `log follow`, `mcp` e `--dashboard` recusam `--json`
porque são teste, fluxos contínuos ou reservam o stdout; até essa recusa é
devolvida como um único envelope válido. `show`,
`log tail` e `log summary` possuem resultados estruturados — `log summary` é a
via recomendada para automação sobre o tráfego. Veja formatos por comando em
[`REFERENCE.md`](REFERENCE.md#saída-json).

## Serviço, defaults e estado

```powershell
wufw enable
wufw disable
wufw reload
wufw reset
wufw default deny incoming
wufw default allow outgoing
wufw status numbered
wufw status verbose
```

`enable` salva primeiro o baseline, habilita os perfis do Windows e aplica regras,
defaults e logging do WUFW. `disable` desabilita somente regras/tarefas do WUFW e
restaura exatamente os campos de perfil anteriores; ele nunca desliga globalmente
o Firewall do Windows. Regras, defaults e logging podem ser editados enquanto o
WUFW está inativo, mas só afetam o tráfego no próximo `enable`.

`reset` remove os artefatos WUFW, restaura hardening e baseline e volta apenas o
estado declarativo do WUFW para inbound block / outbound allow. Regras externas
e o estado global anterior do Firewall do Windows são preservados.

`default deny incoming` não desabilita regras Allow preexistentes do Windows.
Para uma postura fechada e reversível, use `harden`.

## Hardening reversível

```powershell
wufw --dry-run harden incoming
wufw harden incoming
wufw harden all keep "*Remote Desktop*"
wufw harden status
wufw unharden all
```

O scan usa `ActiveStore -TracePolicyStore`. Somente regras locais Allow do
`PersistentStore` são candidatas. GPO, MDM, regras geradas e regras de serviço
são contadas como protegidas e nunca são alteradas.

O manifesto `%ProgramData%\wufw\hardening.json` é gravado antes das mudanças.
Falhas de restauração permanecem nele para nova tentativa. Padrões permanentes
de preservação ficam em `%ProgramData%\wufw\harden-keep.txt`.

## Limit

```powershell
wufw limit 22/tcp
wufw limit from 10.0.0.0/8 to any port 22 proto tcp
wufw limit-watcher status
```

Por segurança, `limit` aceita apenas entrada TCP, exige uma porta, recusa escopo
por interface e eleva logging para `medium`. O observador:

- roda como SYSTEM usando `pwsh.exe`;
- conta apenas SYN sem ACK;
- correlaciona origem, destino, portas e protocolo da regra;
- cria bloqueios temporários locais com nomes estáveis;
- registra falhas em `%ProgramData%\wufw\limit\watcher.log`.

O padrão bloqueia a origem após 6 SYN sem ACK dentro de 30 segundos e mantém o
bloqueio por 30 segundos. No schema declarativo, `limitHits` aceita 2–1000 e
`limitSeconds` aceita 5–3600.

Ainda é uma aproximação do netfilter baseada no log do Defender. Para proteção
contra brute force em produção, prefira controles do próprio serviço, IPsec,
WFP nativo ou uma solução de endpoint dedicada.

## Logging e monitoramento

```powershell
wufw logging low
wufw logging medium
wufw log path
wufw log tail --drops --port 445,3389 --lines 50
wufw log follow in --from 192.168.1.0/24
wufw log summary --drops --window 300
wufw --json log summary
wufw monitor --window 120 --interval 2
wufw monitor --record eventos.jsonl
```

`--source file` é o padrão e lê todos os caminhos distintos configurados nos
perfis Domain, Private e Public. `WUFW_LOG` pode indicar um arquivo sintético.

### Fonte ETW/WFP

```powershell
wufw etw status
wufw etw enable all
wufw log tail --source etw --drops
wufw log follow --source etw --port 3389
wufw monitor --source etw --window 60
wufw etw disable
```

Essa fonte usa `Get-WinEvent` sobre os eventos WFP 5156 (permitido) e 5157
(bloqueado) do log Security. Por padrão, `--source etw` é somente leitura: não
muda a auditoria. Os comandos de gerenciamento são:

```powershell
wufw etw status
wufw etw enable all       # sucesso e falha: 5156 e 5157
wufw etw enable success   # somente 5156
wufw etw enable failure   # somente 5157
wufw etw disable          # restaura exatamente o estado original salvo
```

`enable` usa a API nativa de auditoria do Windows, independente do idioma do
sistema. Antes da primeira alteração, grava atomicamente o estado original em
`%ProgramData%\wufw\etw-audit.json`; depois de aplicar, consulta novamente a
política. `disable` só apaga esse manifesto após confirmar a restauração. Se uma
GPO prevalecer, o comando falha e mantém o manifesto para nova tentativa.

Também existe ativação automática, mas ela é sempre opt-in:

```powershell
wufw log follow --source etw --auto-enable
wufw monitor --source etw --auto-enable
```

`--auto-enable` habilita sucesso e falha, preservando o estado anterior. Ele não
desabilita a auditoria quando `follow`/`monitor` termina, porque outro consumidor
pode estar usando os eventos; finalize conscientemente com `wufw etw disable`.
Sem manifesto, `etw disable` se recusa a adivinhar o estado anterior. O comando
`wufw --force etw disable` força auditoria nenhuma e só deve ser usado quando o
impacto sobre outras ferramentas for conhecido.

A auditoria pode gerar volume alto. A leitura do Security e qualquer mudança
geralmente exigem terminal elevado. `--source etw` é mais responsivo que
`pfirewall.log`, mas não é um driver/callout WFP.

Filtros compartilhados por `tail`, `follow`, `summary` e `monitor`:

- `--drops`, `--allows`;
- `in`, `out`, `--inbound`, `--outbound`;
- `--port LISTA` e `--not-port LISTA` (listas e faixas: `80,443,8000:8999`);
- `--proto LISTA` (`tcp,udp,icmp,icmpv6`);
- `--from ENDEREÇOS`, `--to ENDEREÇOS` (listas de IP/CIDR/faixa);
- `--app PADRÃO` (somente ETW; curinga implícito);
- `--source file|etw`;
- `--auto-enable` (somente com `--source etw`).

O painel `monitor` abre na visão de fluxos (origem → destino:porta/proto com
nome de serviço) e tem seis visões nas teclas `1`–`6` (fluxos, origens,
destinos, portas, protocolos, aplicações ETW); `s` cicla. Cada visão lista
até 20 linhas, ajustadas à altura do console. `↑`/`↓` e `Enter`
abrem o detalhe do fluxo — classe do endereço, regra declarada provável,
processo escutando na porta — e `r` mostra a regra sugerida pronta para copiar;
o monitor nunca aplica regras. `f` filtra em runtime com a mesma sintaxe da
CLI (sem hifens), afetando só a visão; `d` mostra só bloqueios e `a` só
permitidos (mutuamente exclusivos), `n` exibe/oculta
o ruído de rede local, `p` pausa, `c` limpa, `+`/`-` ajustam a janela, `w`
grava um resumo em arquivo com todos os fluxos da janela (sem o corte de tela),
`h` abre a ajuda e `q` sai com o resumo da sessão.

O painel declara pontos cegos (logging `low`/`off`, auditoria ETW inativa),
destaca eventos perdidos pelo log do Windows e emite alertas conservadores com
evidência para varredura de portas, força bruta e origem externa nova.
`--record ARQUIVO.jsonl` grava cada evento filtrado em JSON Lines; `--resolve`
ativa DNS reverso opcional no detalhe (gera consultas DNS).

`wufw log summary` entrega a mesma agregação do painel em leitura finita —
com `--json` para scripts e CI, que é exatamente o que `monitor` recusa por
ser fluxo contínuo. `--top N` controla o tamanho das listas e `--top 0`
devolve a agregação completa de fluxos, sem corte.

## Aplicações

```powershell
wufw app list
wufw app info "WWW Full"
wufw app default skip
wufw app default deny
wufw app update
wufw app update "Meu Perfil" --add-new
```

`app update` recompila regras que referenciam perfis. `--add-new` aplica a
política `app default` somente a perfis ainda não registrados em `knownApps`.

## Compatibilidade e diferenças inevitáveis

- `reject` é exibido no estado, mas o Defender faz drop silencioso.
- `log` e `log-all` por regra são metadados; o log real é por perfil.
- `routed` é armazenado, mas depende de RRAS e configuração externa.
- Regras `ufw route ...` não são aceitas; encaminhamento deve ser configurado em RRAS.
- Uma regra Block externa/GPO pode prevalecer sobre Allow do wufw.
- Ambientes que desabilitam Local Policy Merge podem ignorar regras locais.
- A ordem é emulada somente quando o complemento é representável com segurança.
- Recortes são limitados a 512 fragmentos; acima disso o Block original é
  mantido com aviso para evitar explosão combinatória.

Portanto, “100% compatível” significa cobertura de sintaxe e intenção onde o
Windows oferece primitivas equivalentes, com erro/aviso explícito no restante;
não significa reproduzir recursos ausentes do kernel do Windows.

## Testes

```powershell
wufw self-test
.\test.ps1       # parser + self-test + cenários CLI/dry-run isolados
```

O autoteste não chama cmdlets mutáveis do firewall. A suíte cobre intervalos,
endereços, máscaras, parser, validação de ações, precedência, hardening,
correlação de `limit`, parser do log, filtros ricos, classificação de tráfego,
agregações e detecções do monitor, ETW, ciclo de vida, auditoria conservadora,
aprendizagem, contexto/redação, contratos MCP/Consultor e renderização. Há cerca
de 193 testes puros em `self-test` e cerca de 91 cenários externos em `test.ps1`,
sempre com `%ProgramData%` isolado. Caminhos NetSecurity precisam de testes de
integração em VM Windows com snapshot, incluindo GPO, reboot e sessão remota.

O ensaio destrutivo e reversível de integração deve ser executado somente em
uma VM VirtualBox isolada, sem rota IPv4 padrão e com snapshot já criado:

```powershell
pwsh -File .\integration-vm.ps1 -IUnderstandThisChangesFirewall
```

O script recusa execução no host físico ou com NAT/rota externa ativa. Ele
valida instalação e atualização, ETW/WFP com restauração, regras reais,
preservação exata do baseline e de regras externas durante `disable`, `reset` e
desinstalação, hardening/unhardening, `limit`, expiração real, aprendizagem com
log sintético, observabilidade (`log summary` com log sintético e com eventos
WFP reais, filtros ricos, alerta de varredura e direção do `suggest`) e
auditoria/limpeza. Ao final grava
`integration-result.json` e `integration-transcript.txt` ao lado do script.

A versão pública atual é **1.2.0** (17 etapas de integração no script, cerca de
193 autotestes internos e 91 testes externos no host com `%ProgramData%`
isolado). A última execução registrada da VM de integração foi feita sobre o
build **1.1.0** (16 etapas então existentes) em Windows 11 25H2 pt-BR isolado e
confirmou desinstalação/limpeza final, ausência de rota padrão e preservação da
sentinela externa; a 17ª etapa (observabilidade) entrou depois e ainda não tem
execução registrada. GPO/MDM reais, reboot durante rollback e queda deliberada
de uma sessão RDP são cenários ambientais adicionais recomendados, não alegados
como cobertos.

Para ajuda embarcada completa:

```powershell
wufw help all
wufw help options
wufw help schema
wufw help json
wufw help doctor
wufw help rules
wufw help temporary
wufw help learn
wufw help audit
wufw help monitor
wufw help dashboard
wufw help mcp
wufw help troubleshooting
wufw help safety
```

Aliases contextuais tornam a descoberta direta: `wufw help allow` abre regras,
`wufw help show` abre relatórios e `wufw help uninstall` abre instalação e
desinstalação. Um tópico inválido informa como voltar ao índice.

## Releases e versionamento

O WUFW segue [Semantic Versioning](https://semver.org/): **major** para
mudança incompatível (formato de estado, contratos da CLI/JSON/API), **minor**
para capacidade nova compatível, **patch** para correção. O número nunca é
editado à mão — a fonte única é `$script:WufwVersion` em `wufw.ps1` (espelhada
em `version.txt`), mantida automaticamente.

**Fluxo de mudança (obrigatório):**

1. Abra uma [issue](https://github.com/rronqui/WUFW/issues) (template bug ou
   feature).
2. Crie a branch a partir da `main` atualizada: `fix/#N-descricao` ou
   `feat/#N-descricao` (N = número da issue).
3. Commits em [Conventional Commits](https://www.conventionalcommits.org/):
   `fix:` → patch, `feat:` → minor, `!` ou `BREAKING CHANGE:` → major. O hook
   `commit-msg` valida o título localmente.
4. Push da branch e PR com `Closes #N` no corpo. O CI (`quality`) roda parser,
   self-test e suíte externa; a branch `main` é protegida por ruleset (sem push
   direto, PR obrigatório).
5. Merge por squash quando o CI estiver verde.

**Como o release sai:** o [release-please](https://github.com/googleapis/release-please-action)
lê os commits Convencionais desde a última tag e mantém um PR permanente que
atualiza `CHANGELOG.md`, `version.txt`, `.release-please-manifest.json` e as
linhas marcadas com `x-release-please-version`. Quando decidir lançar, mergue
esse PR; o merge cria a tag `vX.Y.Z` e a GitHub Release automaticamente. A
cadência é decisão humana — o PR de release nunca é mesclado por automação.
O secret `RELEASE_PLEASE_TOKEN` existe porque PRs criados com `GITHUB_TOKEN`
não disparam outros workflows (o CI jamais rodaria no PR de release).

**Hooks locais:** após clonar, rode `pwsh -File .\setup-hooks.ps1`. Instala
`commit-msg` e `pre-push` (bloqueia push direto na `main`; bypass de
emergência: `git push --no-verify`).

**Atualizar instalação local após release:** baixe o novo zip na página de
[Releases](https://github.com/rronqui/WUFW/releases), confira o SHA256 e rode
`install.ps1` novamente (idempotente; preserva estado em `%ProgramData%\wufw`
— faça backup desse diretório antes de releases que migrem dados; migrações de
estado são sempre forward-only).
