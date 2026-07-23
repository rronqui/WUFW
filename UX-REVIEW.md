# WUFW 1.1.0 — revisão completa de UX/UI

Esta revisão cobre toda a interface pública do WUFW: descoberta, ajuda,
consultas, mutações, erros, automação, monitor, instalação e desinstalação. Em
uma ferramenta de firewall, “UI” é a interface do terminal e “bom design” inclui
principalmente compreensão do estado, prevenção de bloqueio e recuperação.

O objetivo não é prometer risco zero — alterações de firewall sempre dependem
da topologia e das políticas do Windows — mas tornar o comportamento previsível,
explicável e seguro por padrão.

## Resultado da auditoria

| Área | Critério de aceite | Implementação 1.1.0 |
|---|---|---|
| Descoberta | Usuário encontra uma rota segura sem ler um manual longo | `help` curto, famílias de tarefas e seção “Comece com segurança” |
| Ajuda contextual | Sintaxe, risco, exemplos e próxima ação junto da tarefa | 26 tópicos, `help COMANDO`, `COMANDO --help` e `help all` |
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

## Verificação contra regressões

`test.ps1` cobre parser, ajuda progressiva, documentação, opções inválidas,
sugestão de comando, estados inativos/vazios, JSON não interativo e resultados
estruturados, timestamps multilíngues, ciclo de vida, revisão obsoleta, cleanup
conservador, `log summary` (JSON e humano) e filtros ricos, sempre com
`%ProgramData%` temporário. `self-test` valida a lógica pura, incluindo as
agregações, detecções e a renderização do monitor. Testes que alteram
firewall, auditoria ou tarefas pertencem à VM de integração e não devem ser
executados no Windows de uso local.

Para a sequência segura de validação, consulte “Testes” no README e “Testes e
alegações” na referência.
