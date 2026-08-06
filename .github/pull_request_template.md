<!-- Todo PR precisa vincular uma issue. O release-please abre seus próprios PRs
     com título próprio — este template vale para PRs comuns. -->

Closes #

## O que muda

<!-- Uma intenção por PR (ver CONTRIBUTING.md). -->

## Risco operacional

<!-- Lockout? Exige elevação? Toca ETW/auditoria/tarefas SYSTEM? -->

## Como testou

<!-- self-test, test.ps1, VM de integração, reprodução manual. -->

- [ ] `pwsh -File .\wufw.ps1 self-test` e `pwsh -File .\test.ps1` verdes
- [ ] Mensagem do commit em Conventional Commits (`feat:`, `fix:`, ...)
