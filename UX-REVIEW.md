# WUFW 1.2.0 — revisão completa de UX/UI

Esta revisão cobre toda a interface pública do WUFW: descoberta, ajuda,
consultas, mutações, erros, automação, monitor, instalação e desinstalação. Em
uma ferramenta de firewall, “UI” é a interface do terminal e “bom design” inclui
principalmente compreensão do estado, prevenção de bloqueio e recuperação.

O objetivo não é prometer risco zero — alterações de firewall sempre dependem
da topologia e das políticas do Windows — mas tornar o comportamento previsível,
explicável e seguro por padrão.

## Resultado da auditoria

| Área | Critério de aceite | Implementação 1.2.0 |
|---|---|---|
| Descoberta | Usuário encontra uma rota segura sem ler um manual longo | `help` curto, famílias de tarefas e seção “Comece com segurança” |
| Ajuda contextual | Sintaxe, risco, exemplos e próxima ação junto da tarefa | 27 tópicos, `help COMANDO`, `COMANDO --help` e `help all` |
| Hierarquia visual | Títulos, alertas, comandos e detalhes distinguíveis | Hierarquia textual com cor opcional, nunca semântica |
| Acessibilidade | Funcionar sem cor e em saída capturada | suporte a `NO_COLOR`; texto preserva todos os estados |
| Largura do terminal | Evitar tabelas desenhadas para uma largura fixa | largura adaptativa e colunas essenciais nas visões principais |
| Estado inativo | Não esconder a configuração declarada | `status` exibe regras inativas e explica que não afetam tráfego |
| Estados vazios | Não mostrar silêncio ou tabela ambígua | mensagens específicas em regras, snapshots, listening, logs e apps |
| Erros de entrada | Explicar o erro e a recuperação | código 2 para opção global malformada, sugestão de comando e indicação de `help` |
| Operações destrutivas | Mostrar impacto e pedir consentimento | confirmações, `--dry-run`, resumo, rollback e proteção de sessão remota |
| Regra temporária | Tornar duração, executor e falha visíveis | UTC explícito, lista/extend/revoke, tarefa única e diagnóstico profundo |
| Aprendizagem | Separar observação, decisão e aplicação | start/status/stop/review/apply/discard; seleção e digest obrigatórios |
| Limpeza | Automatizar somente decisões comprováveis | `safe` conservador, sombra opt-in e preservação absoluta de regras externas |
| Cancelamento | Confirmar que nada aconteceu | mensagem explícita de cancelamento sem alteração |
| Automação | Nunca misturar texto humano com dados | envelope JSON único, código de saída e `data/messages/warnings` |
| Não interatividade | Pipeline não pode ficar esperando prompt | `--json` recusa confirmação ausente e orienta `--dry-run` + `--force` |
| Tarefas longas | Feedback útil sem poluir logs | progresso apenas em console interativo; resumo final estruturado |
| Monitor | Controles e limites adequados ao meio | painel só em console com visões, drill-down, filtros de runtime e resumo de sessão; redirecionamento orienta `log follow`/`log summary` |
| Monitor: silêncio explicado | Tela vazia nunca é ambígua | pontos cegos declarados (logging low/off, auditoria ETW inativa) com o comando de correção junto |
| Monitor: sinal vs. ruído | Destaque para o que exige atenção | ruído local colapsado, alertas conservadores com evidência, eventos perdidos sempre visíveis |
| Monitor: ação segura | Da observação à correção sem risco | detalhe mostra regra declarada provável e regra sugerida pronta para copiar; nada é aplicado pelo painel |
| Instalação | Validar sem assustar nem alterar firewall | staging/rollback, autoteste isolado e resultado conciso |
| Desinstalação | Tornar consequências e recuperação visíveis | resumo prévio, recusas de combinações inseguras e restauração antes da remoção |
| Documentação | Separar aprendizado, referência e auditoria | README operacional, REFERENCE completa e este registro |

## Dashboard web (`wufw --dashboard`)

O painel web é a única superfície gráfica do produto e recebeu os mesmos
critérios da CLI. Duas regras governam o desenho: **nunca afirmar o que não se
sabe** e **nunca deixar a ausência de dado parecer ausência de tráfego**.

Flags: `--dashboard-port N` (1024–65535, padrão 8420), `--no-open` e
`--ai-endpoint URL` só são válidas junto de `--dashboard`. A API HTTP é interna
ao frontend; status/alertas/preferências usam WebSocket.

A primeira versão renderizava oito painéis de peso igual numa grade. Medido em
1600px: 2926px de página (3 a 4 telas de rolagem) e 22% da área ocupada por
vão de grade — consequência de um card de 1123px conviver na mesma linha com
outro de 163px. Nenhum algoritmo de empacotamento resolve essa disparidade:
colunas CSS zeram o vão mas forçam duas passadas de rolagem, e masonry em grid
piora para 22%.

A correção foi na origem: **uma seção por vez**, cada uma com o layout que a
sua informação pede, sob uma navegação lateral persistente.

- `Visão geral` responde "está tudo bem agora?" sem rolagem: indicadores,
  alertas, postura de segurança e principais fluxos.
- `Exposição` responde "o que esta máquina oferece à rede?". As demais seções
  são retrospectivas — mostram tráfego que já passou e regras já declaradas —
  e nenhuma respondia a pergunta primária de quem defende um host. A seção
  enumera as portas em escuta, resolve processo e escopo de bind, e cruza cada
  uma com a política de entrada. Uma porta só é classificada como **exposta**
  quando satisfaz as duas condições: alcançável pela rede (bind em `0.0.0.0`,
  `::` ou numa interface) **e** permitida pelo firewall. Bind em loopback é
  inalcançável de fora, tenha a regra que tiver; e regra restrita a uma origem
  (`deny in from 203.0.113.9 to any port 3389`) não conta como proteção da
  porta, porque ela segue aberta para todo o resto — contá-la seria falsa
  segurança. Cada linha exposta traz o comando de fechamento pronto.
  Sockets UDP na faixa dinâmica formam classe à parte: UDP não tem estado
  *listen*, então a enumeração devolve também o socket de **cliente**, que
  aparecia como "escutando em toda a rede" e inflava a superfície em ~40%
  (62 pontos viravam 29 reais). Ficam fora da contagem, mas nunca escondidos:
  um serviço UDP legítimo pode usar a faixa de propósito (WireGuard em 51820).
- A mesma seção responde **o que mudou nas últimas 24h**: porta nova em
  escuta, política afrouxada, logging rebaixado, regra removida. Auditoria
  avalia a configuração *agora* e o Histórico guarda volume de tráfego —
  nenhum dos dois notava uma porta nova, que é serviço novo ou backdoor.
  Afrouxar é crítico, endurecer é informativo. A chave do retrato não inclui o
  processo: portas compartilhadas (mDNS 5353) têm vários donos e a enumeração
  devolve um qualquer, o que geraria mudança fantasma a cada amostra.
- `Tráfego` ganhou **saídas com cadência regular**. Numa estação a política de
  saída é `allow` e nada distinguia 443 para a Microsoft de 443 para um C2. O
  sinal é o coeficiente de variação dos intervalos entre conexões ao mesmo
  destino: tráfego humano é irregular, canal de comando bate o ponto. O painel
  **não afirma que é C2** — atualizador, telemetria e keepalive também são
  metronômicos; entrega "padrão regular" e a decisão é do operador. Rotular de
  ataque geraria desconfiança no painel inteiro no primeiro falso positivo.
  Rajada, multicast, tráfego bloqueado, entrada e amostra insuficiente são
  descartados; a cor sobe com a regularidade, não com uma severidade inventada.
- **Nome reverso** no drawer, nos alertas e nas abas de origem/destino. Um IP
  sozinho não atribui nada; `dns.google` ou `ec2-….compute.amazonaws.com` sim.
  O nome nunca substitui o endereço — o IP é o que casa com regra e filtro, o
  nome é contexto, e a hierarquia visual diz isso. Fica fora do eixo dos
  gráficos de propósito: lá a truncagem preserva o fim e um nome longo comeria
  o IP inteiro. O servidor é um laço único, então a resolução tem teto de 12
  endereços e orçamento de 1,2s por requisição; o que não couber volta como
  pendente e é repedido, nunca como "sem nome". Multicast, broadcast e
  link-local não geram consulta — não têm PTR e cada tentativa custaria o
  prazo inteiro. Timeout e "não tem PTR" têm prazos de cache diferentes (30s
  contra 5min): a primeira consulta de um processo é a mais lenta e, tratada
  como negativo definitivo, escondia por minutos endereços que resolvem em
  20ms.
- `Histórico` ganhou **eventos de segurança no período**. Os alertas já eram
  gravados em cada tick, mas nunca eram lidos de volta: viviam ~2 min na Visão
  geral e sumiam sem deixar registro — quem saiu da frente da tela não tinha
  como saber que houve varredura. Ticks consecutivos repetem o mesmo alerta
  enquanto o ataque dura, então a linha do tempo colapsa por (tipo, origem,
  porta) num episódio com início, fim e pico de evidência. A **duração** é o
  que o alerta efêmero nunca conseguiu dizer: "força bruta em 3389 por 43min"
  é uma decisão diferente de "força bruta em 3389 por 40s".
- O antigo card `Status` virou faixa de pílulas na barra superior — os mesmos
  quatro valores, sempre visíveis, sem consumir uma célula da grade.
- Em `Tráfego`, tabela e gráfico ficam lado a lado acima de 1200px. Empilhados
  somavam ~1100px de card e obrigavam o resto da tela a orbitar em volta.
- Nenhuma informação foi removida na reorganização; o Sankey foi o único
  elemento eliminado, por três motivos somados (ver limites deliberados).

Resultado medido, com os mesmos dados: **2926px → 1000px**, sem rolagem
vertical em 1600px e sem rolagem horizontal em 375px, 1024px e 1600px.

| Área | Critério de aceite | Implementação |
|---|---|---|
| Silêncio explicado | Painel vazio nunca é ambíguo | pontos cegos do servidor (logging off/low, log inacessível) viram faixa no topo; a dica do estado vazio deriva do estado real, nunca de texto fixo |
| Dado obsoleto | Gráfico jamais mostra o que já não existe | todos os gráficos são limpos quando a janela esvazia ou a faixa histórica muda; nenhum retém a última série |
| Falha de consulta | Erro de rede não se disfarça de vazio | cada painel tem estado de erro próprio, com a mensagem HTTP e botão de repetir |
| Prioridade visual | Severidade decide a posição na tela | alertas ficam na Visão geral, primeira seção e destino padrão, com contador na navegação; a tabela tem teto de altura |
| Densidade | Nenhum bloco reserva espaço que não usa | gráficos e área de histórico só ocupam altura quando têm dados |
| Legibilidade de gráfico | Rótulo longo não vira ruído | barras horizontais com rótulo no eixo Y e texto completo no tooltip |
| Ação por linha | Drill-down descoberto sem instrução | botão "Detalhe" explícito em cada linha, além de duplo clique e Enter — duplo toque não funciona em touch |
| Diálogos | Foco e leitura seguem o diálogo | drawer e modal movem o foco para dentro, prendem o Tab, restauram o foco ao fechar e marcam o fundo como `inert` |
| Atalhos | Teclado não age no que está oculto | com diálogo aberto só Esc responde; o rodapé descreve os atalhos que existem de fato |
| Contraste | Texto legível nos dois temas | todos os pares texto/fundo em ≥ 4,5:1 (WCAG AA), medidos por varredura de cada elemento contra o seu fundo real |
| Escala tipográfica | Nada ilegível, em lugar nenhum | piso de 12px na interface **e no interior dos gráficos**, que tinham 9px e 10px cravados em JavaScript, fora do sistema |
| Responsividade | Sem corte nem rolagem horizontal | varredura instrumentada em 375px, 1024px e 1600px, em todas as seções |
| Tamanho de fonte | Respeitar a preferência do navegador | raiz em `100%` e componentes em `rem`, inclusive a tipografia do ECharts; antes a raiz era 14px fixo |
| Alvo de toque | Mínimo de 24x24 (WCAG 2.2 AA) | botões de linha, toggles, remoção de chip e fechamento de faixa |
| Densidade da grade | Sem vão entre blocos | uma seção por vez; a grade de oito painéis desperdiçava 22% da área em 1600px |
| Somente leitura | O painel nunca muta o firewall | nenhum endpoint de escrita; o Consultor sugere comandos e o usuário aplica na CLI |
| Consultor | Resposta útil sem IA configurada | expert system offline determinístico; a camada LLM é opcional e cai para o offline em qualquer falha |
| Consultor: partida | Quem não sabe formular também consegue perguntar | quatro perguntas de partida clicáveis, todas atendidas pela análise offline |
| Escopo do score | Higiene de configuração não se confunde com ameaça | o card diz explicitamente que não reflete ataques em curso; com o WUFW inativo o medidor fica âmbar e avisa que as regras não estão em vigor |
| Resposta proporcional | O comando oferecido é o que o alerta recomenda | força bruta gera `wufw limit`; varredura gera `wufw deny` — antes o texto dizia "limit" e o botão copiava "deny" |
| Gráficos não-cartesianos | Sem eixo fantasma | medidor, donut e treemap usam tema sem `xAxis`/`yAxis` |
| Gráfico em seção oculta | Nasce com o tamanho certo | `IntersectionObserver` remede ao aparecer; antes o histograma ficava esmagado em ~20px |
| Conteúdo alto | Nada é cortado sem aviso | cards sem teto de altura (a rolagem é da página); tabelas longas mantêm teto próprio e a paginação fica em barra fixa |
| Tema por URL | Suporte e captura sem depender de clique | `?theme=light` e `?theme=dark` |

## Fluxo recomendado ao usuário

```text
descobrir       wufw help
diagnosticar    wufw doctor
aprofundar      wufw doctor --deep
visualizar      wufw --dry-run COMANDO
proteger        wufw snapshot create NOME
aplicar         wufw COMANDO
verificar       wufw status verbose
recuperar       wufw rollback TOKEN / snapshot restore NOME
```

Esse fluxo aparece na ajuda e na documentação para reduzir dependência de
memória. Em acesso remoto, a proteção é mais rígida: comandos restritivos são
recusados sem aceitação explícita do risco e podem armar rollback temporizado.

## Linguagem e consistência

- Verbos de comando permanecem compatíveis com UFW e scripts existentes.
- Rótulos explicativos e mensagens são em português claro.
- “Aviso” indica condição que merece atenção; “Erro” indica que a tarefa não foi
  concluída; inatividade normal não é apresentada como falha.
- Mensagens começam pelo resultado e, quando necessário, terminam pela ação de
  recuperação. Erros não dependem de pontuação, cor ou conhecimento interno.
- Saída humana pode evoluir para melhorar leitura. O contrato para integrações é
  `--json`, não a raspagem de tabelas.

## Automação e dados estruturados

O envelope schema 1 separa identidade, sucesso, código, dados, mensagens e
alertas. Consultas e mutações relevantes devolvem dados próprios do comando. O
modo JSON implica saída silenciosa, suprime tabelas/progresso e nunca solicita
entrada interativa.

Para uso robusto em scripts:

```powershell
$result = wufw --json status | ConvertFrom-Json
if (-not $result.ok) { throw $result.messages[0].message }
$result.data.rules
```

Fluxos infinitos (`monitor`, `log follow`) e o autoteste recusam JSON em vez de
emitir um documento incompleto. Para eventos finitos, use `log tail --json`.
As três famílias novas preservam o mesmo contrato: `temporary` expõe datas e
tempo restante; `learn` expõe janela, digest, risco e seleção; `cleanup` expõe
IDs candidatos/removidos. Nenhuma delas abre prompt quando `--json` está ativo.

## Limites deliberados

- O painel `monitor` é uma TUI e depende de console real; não tenta simular
  interação em CI, pipes ou leitores que não expõem teclas. A alternativa
  finita oficial para automação é `wufw log summary [--json]`, que espelha as
  mesmas agregações e alertas do painel.
- Toda a lógica nova do monitor (filtros, agregações, classificação,
  detecções, renderização) vive em funções puras cobertas pelo `self-test`; a
  casca interativa permanece fina e é validada manualmente.
- As detecções (varredura, força bruta, origem nova) são alertas com evidência,
  não vereditos, e jamais disparam ação automática.
- Tabelas humanas priorizam leitura e podem truncar conteúdo longo conforme o
  host. `--json` preserva os valores completos.
- Cores dependem do host do terminal e são opcionais. `NO_COLOR` oferece uma
  escolha portátil e previsível.
- Nenhum texto de confirmação substitui snapshot/console local quando uma
  política pode interromper conectividade.
- Aprendizagem é supervisionada, não autônoma: ausência de processo residente e
  de aplicação automática é uma escolha de segurança e de previsibilidade.
- Auditoria não chama uma regra de sombreada quando filtros não permitem prova
  integral; a interface prefere “não classificado” a falsa certeza.
- A coluna de expiração aparece em `status` somente quando existe regra
  temporária, preservando densidade visual para o caso comum.
- O dashboard é somente leitura por decisão de projeto: toda mutação continua
  na CLI, onde existem `--dry-run`, confirmação, snapshot e rollback. Um botão
  de "aplicar" no navegador contornaria essas proteções.
- O histórico grava uma amostra por minuto com o delta do período. Amostrar a
  cada tick multiplicaria o volume em disco por trinta e faria a consulta de
  30 dias percorrer mais de um milhão de linhas no laço único do servidor.
- A aba "Apps" exige fonte ETW: o `pfirewall.log` não traz o executável. Ela
  fica desabilitada, com o motivo no `title`, em vez de exibir lista vazia.

## Verificação contra regressões

`test.ps1` (~91 cenários) cobre parser, ajuda progressiva, documentação, opções
inválidas, sugestão de comando, estados inativos/vazios, JSON não interativo e
resultados estruturados, timestamps multilíngues, ciclo de vida, revisão
obsoleta, cleanup conservador, `log summary` (JSON e humano), filtros ricos,
flags do Dashboard e contrato MCP, sempre com `%ProgramData%` temporário.
`self-test` (~193 casos) valida a lógica pura, incluindo as agregações,
detecções e a renderização do monitor, além de histórico, postura, notificações,
contexto/redação e contratos do Consultor/MCP. Do dashboard, cobre o
contrato de linhas enviadas ao frontend, o recorte por faixa do histórico, a
poda do dedup de notificações, as horas silenciosas e a leitura em cauda do
log. A casca visual (foco em diálogos, limpeza de gráficos, estados de erro)
é validada manualmente no navegador, nos temas claro e escuro e em 375px,
800px e 1440px. Testes que alteram
firewall, auditoria ou tarefas pertencem à VM de integração e não devem ser
executados no Windows de uso local.

Para a sequência segura de validação, consulte “Testes” no README e “Testes e
alegações” na referência.
