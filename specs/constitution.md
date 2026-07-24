# Spec Kit Constitution

> **Repositório:** WUFW-dashboard
> **Status:** RATIFIED
> **Data:** 2026-07-24

Esta constituição define os princípios não negociáveis que governam todo
artefato produzido sob o padrão **GitHub Spec Kit** neste repositório. Cada
feature nova deve satisfazê-la; mudanças a features existentes devem preservar
sua compatibilidade.

## Princípios

### 1. Contrato antes de implementação
Nenhuma linha de código é escrita antes que `spec.md`, `plan.md`, `tasks.md` e
`interface-contract.md` estejam completos e aprovados. Os artefatos são a fonte
de verdade; o código é consequência.

### 2. Segurança por padrão
- O dashboard é **somente leitura para o firewall**. Toda mutação continua
  passando pela CLI (`Invoke-WufwMain`) com suas validações, confirmações e
  proteções existentes.
- Bind de rede restrito a `localhost` (nunca `0.0.0.0` ou `+`).
- Headers de segurança (`CSP`, `X-Content-Type-Options`, `X-Frame-Options`,
  `Referrer-Policy`, `Cache-Control`) em toda resposta HTTP.
- Chave LLM cifrada com DPAPI em repouso, em claro somente em header
  `Authorization` na chamada HTTP ao endpoint.
- Sem dependências externas em runtime (vendor estático apenas).

### 3. Compatibilidade com o existente
- `wufw.ps1` permanece funcionalmente intacto: nenhum comando, flag ou schema
  JSON existente é quebrado.
- O dashboard é dot-sourced **somente** quando `--dashboard` está presente.
- O instalador (`install.ps1`) usa staging + backup + rollback e preserva
  state, advisor e history quando não há `-PurgeState`.

### 4. Fail-closed explícito
- Sem elevação: log acessível via `WUFW_LOG`; padrão do Defender marcado como
  "inacessível"; drift = `null` ("não verificado"); ETW desabilitado; history
  pausado; banner persistente.
- Porta em uso: mensagem específica, exit 1, sem fallback automático.
- `--json` com `--dashboard`: erro envelope (código 1).
- LLM timeout/erro: fallback para expert system com nota visível.

### 5. Paridade verificável
- Cada feature do monitor TUI (`Invoke-WufwMonitor`) tem equivalente no
  dashboard ou está marcada como `fora de escopo` com justificativa.
- Cada critério de aceite (AC-NNN) tem ao menos uma tarefa (T-NNN) que o
  implementa e ao menos um teste que o verifica.

### 6. Rastreabilidade
- `tasks.md` referencia `AC-NNN` em cada item.
- `interface-contract.md` referencia os endpoints e mensagens WS consumidas
  por `tasks.md`.
- Mudanças em artefatos existentes são registradas no changelog do próprio
  artefato.

### 7. Documentação como produto
- Help embarcado atualizado quando a CLI ganha subcomando.
- `Get-WufwClosestCommand` atualizado para sugerir `dashboard` e `advisor`.
- UX/UI seguem princípios documentados (hierarquia, empty states, loading,
  error, acessibilidade WCAG AA, responsividade, dark/light theme).

## Convenções de nomenclatura

| Artefato | Pasta | Convenção |
|---|---|---|
| `spec.md` | `./specs/<feature>/` | `<feature>` em kebab-lowercase |
| `plan.md` | `./specs/<feature>/` | mesmo |
| `tasks.md` | `./specs/<feature>/` | mesmo |
| `interface-contract.md` | `./specs/<feature>/contracts/` | mesmo |
| `constitution.md` | `./specs/` | único por repositório |

## Versionamento de contrato

- Contratos de interface seguem SemVer (`MAJOR.MINOR.PATCH`).
- Quebra de schema = bump `MAJOR`.
- Campo novo opcional = bump `MINOR`.
- Correção de typo/descrição = bump `PATCH`.

## Mudanças na constituição

Esta constituição é revisada somente com aprovação explícita do mantenedor.
Mudanças incrementais devem preservar os princípios existentes; mudanças
estruturais exigem migração dos artefatos em vigor.
