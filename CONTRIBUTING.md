# Contribuindo

Contribuições são bem-vindas desde que preservem o contrato de segurança do
WUFW: **falha fechada**, mutações explícitas, Dashboard/MCP somente leitura e
sem “atalhos” que abram tráfego sob incerteza.

## Ambiente

- Windows 10/11 (ou Server) com módulo `NetSecurity`
- PowerShell 7.2+ (`pwsh`)
- Terminal elevado só quando o teste exigir mutação real — prefira VM

## Antes do patch

```powershell
pwsh -File .\wufw.ps1 self-test
pwsh -File .\test.ps1
```

Testes que alteram firewall, auditoria ou tarefas SYSTEM **somente** em VM com
snapshot:

```powershell
pwsh -File .\integration-vm.ps1 -IUnderstandThisChangesFirewall
```

## Estilo de mudança

1. **Correção de bug:** reproduza, corrija na origem, mantenha ou acrescente
   cobertura em `self-test` / `test.ps1` quando o contrato for observável.
2. **Feature:** atualize ajuda embarcada (`Show-WufwHelp`), `README.md` e
   `REFERENCE.md` no mesmo PR. Se afetar UX da CLI/painel, anote em
   `UX-REVIEW.md`.
3. **Dashboard/MCP/Consultor:** nenhuma rota ou ferramenta de mutação de
   firewall. Privacidade `redacted` permanece o teto para LLM externa.
4. **Não** commitar: `dist/`, transcripts de lab, `advisor.json`, certificados,
   dumps de `%ProgramData%\wufw`.

## Commits e PRs

- Mensagens curtas no imperativo (`fix: ...`, `feat: ...`, `docs: ...`).
- PR descreve risco operacional (lockout? elevação? ETW?) e como testou.
- Um PR = uma intenção. Refactors enormes sem ganho de segurança/clareza serão
  recusados.

## Empacotamento local

```powershell
pwsh -File .\pack.ps1
# artefatos em dist\  (zip + SHA256SUMS)
```

## Código de conduta (mínimo)

Seja preciso e respeitoso. Issues de suporte do tipo “minha rede corporativa
inteira quebrou” precisam de evidência (`wufw --json doctor`, ambiente, se havia
console). Abuso, spam ou tentativas de obter ajuda para contornar segurança de
terceiros serão fechados.
