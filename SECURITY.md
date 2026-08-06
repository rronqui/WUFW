# Segurança

## Escopo

O WUFW administra o Windows Defender Firewall e, opcionalmente, auditoria
ETW/WFP, tarefas SYSTEM e um painel local somente leitura. Erros de uso ou de
implementação podem **interromper conectividade remota** (RDP/SSH/WinRM) ou
alterar a superfície de ataque do host.

## Versões suportadas

Recebe correções de segurança a **série minor mais recente** publicada nos
[Releases](https://github.com/rronqui/WUFW/releases) (a versão instalada se
vê com `wufw --version`). Séries anteriores não recebem correções — atualize
para a release atual.

## Como reportar

**Não** abra issue pública com:

- prova de conceito que causa lockout remoto em massa;
- bypass de confirmação/`--accept-lockout-risk` ainda explorável;
- vazamento de dados do Consultor/MCP além do nível de privacidade documentado;
- falha que permita mutar o firewall a partir do Dashboard/MCP (devem ser somente leitura).

Envie o relatório de forma privada:

1. GitHub Security Advisories do repositório, se disponível; ou
2. contato pelo perfil do mantenedor no GitHub (`rronqui`).

Inclua:

- versão (`wufw --version`);
- edição do Windows e versão do PowerShell 7;
- passos mínimos de reprodução em **VM com snapshot**;
- impacto esperado (lockout, bypass, elevação, vazamento);
- se o host de teste tinha console local ou apenas RDP.

Prazo típico de confirmação: alguns dias em base de melhor esforço. Correções
críticas entram em release patch quando possível.

## Uso seguro (operadores)

Antes de mudanças restritivas:

```powershell
wufw self-test
wufw doctor
wufw --dry-run COMANDO
wufw snapshot create antes
```

Em sessão remota, `enable`, `default deny/reject` e `harden incoming` exigem
`--accept-lockout-risk` de propósito. Prefira console local, snapshot de VM ou
`--confirm-within` com caminho de recuperação.

## O que este projeto não promete

- Equivalência total com `ufw`/netfilter (`reject` real, rate limit de kernel).
- Proteção contra GPO/MDM que desabilite Local Policy Merge ou prevaleça sobre regras locais.
- Assinatura Authenticode nos artefatos (a menos que a release declare o contrário).
- Atualização automática.
