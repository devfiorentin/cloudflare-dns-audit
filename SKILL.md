---
name: cloudflare-dns-audit
description: Use when you need to audit Cloudflare DNS records for invalid, orphaned, or misconfigured entries. Triggers: "audit cloudflare dns", "check dns records", "find invalid dns", "dangling cname", "parking domains", "orphaned records", "cloudflare dns validation", "dns mismatch". Works as MCP Server or standalone CLI.
---

# Cloudflare DNS Audit Skill

**MCP Server + CLI** para auditoria completa de DNS no Cloudflare. Identifica automaticamente registros problemáticos que o painel do Cloudflare não mostra claramente (warning 199/200).

## Quando usar

- Cliente passou domínio, você vinculou no Cloudflare, mas tem "warning 199 de 200" e não sabe o que é lixo
- Precisa limpar zona antes de migração/produção
- Quer validar se registros apontam para serviços que ainda existem
- Auditoria de segurança: encontra subdomínios órfãos que podem ser hijacked
- Agência/consultor gerenciando múltiplos clientes

## Instalação Rápida

```bash
# Global (recomendado para MCP)
npm install -g cloudflare-dns-audit

# Ou use direto
npx cloudflare-dns-audit
```

## Configuração (Obrigatório)

Crie token em: https://dash.cloudflare.com/profile/api-tokens

**Permissões mínimas:**
- Zone → DNS → Read
- Zone → Zone → Read

```bash
export CLOUDFLARE_API_TOKEN="cf_xxxxxxxxxxxxxxxxxxxxxxxx"
# Opcional: se tem múltiplas contas
export CLOUDFLARE_ACCOUNT_ID="seu-account-id"
```

## Uso como MCP Server (Claude, Cursor, VS Code)

Adicione ao seu `mcp.json` / `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "cloudflare-dns-audit": {
      "command": "npx",
      "args": ["cloudflare-dns-audit"],
      "env": {
        "CLOUDFLARE_API_TOKEN": "cf_xxxxxxxxxxxxxxxxxxxxxxxx",
        "DNS_RESOLVERS": "1.1.1.1,8.8.8.8,9.9.9.9"
      }
    }
  }
}
```

**Ferramentas disponíveis no chat:**

| Tool | Parâmetros | Uso |
|------|------------|-----|
| `list_zones` | `accountId?`, `perPage?` | Lista domínios acessíveis |
| `audit_zone` | `zoneId`, `zoneName?`, `options?` | Auditoria completa |
| `get_record` | `zoneId`, `recordId` | Detalhe de um registro |
| `bulk_check` | `zones[]`, `options?` | Múltiplas zonas de vez |
| `export_report` | `format`, `zoneId`, `options?` | Exporta Markdown/HTML/CSV |

### Exemplos de prompts

```
"Liste minhas zonas no Cloudflare"
```

```
"Faça auditoria completa do domínio cliente.com e me mostre só os críticos"
```

```
"Audite a zona abc123def456 (nome: cliente.com) e gere relatório HTML"
```

```
"Verifique o registro XYZ na zona cliente.com - acho que é CNAME dangling"
```

```
"Faça auditoria em lote dos meus 5 clientes: zone1:site1.com zone2:site2.com ... e salve relatórios em ./auditorias"
```

## Uso como CLI Standalone

```bash
# Auditoria básica
cf-dns-audit audit exemplo.com

# Por Zone ID
cf-dns-audit audit abc123def456 -n exemplo.com

# Relatório HTML bonito
cf-dns-audit audit exemplo.com -o relatorio.html -f html

# CSV para Excel
cf-dns-audit audit exemplo.com -o relatorio.csv -f csv

# Filtra tipos, ignora proxied
cf-dns-audit audit exemplo.com --only-types A,CNAME --no-proxied

# Lista zonas
cf-dns-audit list-zones

# Registro específico
cf-dns-audit check-record exemplo.com record-id-abc

# Lote (agências)
cf-dns-audit bulk zone1:site1.com zone2:site2.com -o ./relatorios -f html

# Valida token
cf-dns-audit validate-token
```

## O que a auditoria detecta

| Classificação | Severidade | Descrição | Ação típica |
|--------------|------------|-----------|-------------|
| `NXDOMAIN` | 🔴 CRITICAL | Domínio não existe no DNS público | Remover registro |
| `SERVFAIL` | 🔴 CRITICAL | Erro servidor DNS autoritativo | Investigar/Remover |
| `CNAME_LOOP` | 🔴 CRITICAL | Loop infinito CNAME → CNAME | Corrigir cadeia |
| `CNAME_DANGLING` | 🔴 CRITICAL | CNAME aponta para inexistente | Remover/Atualizar |
| `REFUSED` | 🟠 HIGH | DNS recusou query | Verificar delegação |
| `TIMEOUT` | 🟠 HIGH | Timeout em todos resolvers | Verificar conectividade |
| `MISMATCH` | 🟠 HIGH | Cloudflare ≠ DNS público | Sincronizar |
| `PARKING` | 🟡 MEDIUM | Aponta para página parking | Remover se não intencional |
| `ORPHANED` | 🟡 MEDIUM | Padrão legacy (`_acme-challenge`, wildcards, `autoconfig`, etc) | Limpar |
| `STALE` | 🟡 MEDIUM | IP/serviço não responde HTTP | Verificar serviço |
| `WARNING` | 🔵 LOW | Config subótima (TTL baixo, proxy desnecessário, CNAME na raiz) | Ajustar |
| `VALID` | 🟢 INFO | Tudo OK | Manter |

## Padrões de "Lixo" Detectados Automaticamente

**Parking/Placeholder:**
- Nomes contendo: `parking`, `placeholder`, `coming-soon`, `under-construction`, `defaultwebpage`, `sedoparking`, `bodis`
- IPs conhecidos: `192.0.2.1`, `198.51.100.1`, `203.0.113.1`, `104.16.0.1/2`, `172.67.0.1/2`

**Registros Órfãos/Legacy:**
- `_acme-challenge.*` (challenges ACME velhos)
- `*.domain` (wildcards genéricos)
- `autoconfig.`, `autodiscover.`, `mail.`, `webmail.`, `ftp.`
- `cpanel.`, `whm.`, `webdisk.`, `cpcalendars.`, `cpcontacts.`

## Variáveis de Ambiente

| Variável | Padrão | Descrição |
|----------|--------|-----------|
| `CLOUDFLARE_API_TOKEN` | *(req)* | Token Cloudflare |
| `CLOUDFLARE_ACCOUNT_ID` | - | Account ID específico |
| `DNS_RESOLVERS` | `1.1.1.1,8.8.8.8,9.9.9.9` | Resolvers públicos |
| `DNS_TIMEOUT_MS` | `5000` | Timeout query DNS |
| `MAX_CONCURRENT` | `10` | Concorrência paralela |
| `HTTP_CHECK_ENABLED` | `false` | Checa HTTP nos IPs |
| `HTTP_CHECK_TIMEOUT_MS` | `3000` | Timeout HTTP |

## Formatos de Saída

| Formato | Uso | Comando |
|---------|-----|---------|
| **Markdown** | Chat, docs, GitHub | `-f markdown` |
| **HTML** | Visual, compartilhar cliente | `-f html` |
| **CSV** | Excel, planilhas, BI | `-f csv` |
| **JSON** | Integração, CI/CD | `-f json` |

## Integração CI/CD (GitHub Actions)

```yaml
# .github/workflows/dns-audit.yml
name: DNS Audit
on:
  schedule:
    - cron: '0 6 * * 1'  # Toda segunda 6h
  workflow_dispatch:

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: '20' }
      - run: npm install -g cloudflare-dns-audit
      - name: Audit all zones
        env:
          CLOUDFLARE_API_TOKEN: ${{ secrets.CLOUDFLARE_API_TOKEN }}
        run: |
          cf-dns-audit list-zones --per-page 100 | grep -oP '(?<=ID: `)[a-f0-9]{32}' | while read zone; do
            cf-dns-audit audit "$zone" -o "reports/${zone}.html" -f html
          done
      - name: Upload reports
        uses: actions/upload-artifact@v4
        with:
          name: dns-audit-reports
          path: reports/
```

## Estendendo a Skill

### Adicionar novo padrão de detecção

Edite `src/analyzer.ts` → arrays `PARKING_PATTERNS` ou `ORPHAN_PATTERNS`:

```typescript
// Exemplo: detectar subdomínios de staging velhos
const STAGING_PATTERNS = [
  /^staging\./,
  /^dev\./,
  /^test\./,
  /^preview\./,
  /^feature-.*\./,
];
```

### Adicionar novo tipo de classificação

1. Adicione em `types.ts` no `RecordClassificationSchema`
2. Implemente lógica em `analyzer.ts` no método `classify()`
3. Adicione ícone/emoji em `reporter.ts` nos `CLASSIFICATION_ICONS`
4. Adicione severidade em `getSeverity()`

### Customizar resolvers DNS

```bash
# Usa apenas Cloudflare + Google
DNS_RESOLVERS="1.1.1.1,8.8.8.8"

# Adiciona resolver corporativo
DNS_RESOLVERS="10.0.0.1,1.1.1.1,8.8.8.8"
```

## Troubleshooting

| Erro | Solução |
|------|---------|
| `CLOUDFLARE_API_TOKEN não configurado` | Export a variável ou passe via `--token` |
| `Token inválido` | Recriar token com permissões Zone:DNS:Read + Zone:Zone:Read |
| `Zone não encontrada` | Verifique Zone ID (32 chars hex) ou nome do domínio |
| `Timeout DNS` | Aumente `DNS_TIMEOUT_MS` ou reduza `MAX_CONCURRENT` |
| `Muitos false positives` | Ajuste patterns em `analyzer.ts` ou use `--only-types` |

## Publicar no npm/GitHub

```bash
# 1. Atualize package.json com seu usuário/repo
# 2. Build e teste
npm run build
npm test

# 3. Login no npm
npm login

# 4. Publica
npm publish --access public

# 5. Tag release no GitHub
git tag v1.0.0
git push origin v1.0.0
```

## Estrutura do Projeto

```
cloudflare-dns-audit/
├── src/
│   ├── index.ts          # MCP Server principal
│   ├── cli.ts            # CLI standalone
│   ├── types.ts          # Types Zod + TypeScript
│   ├── cloudflare-client.ts  # Wrapper Cloudflare API
│   ├── dns-resolver.ts   # Resolvedor DNS público multi-server
│   ├── analyzer.ts       # Classificação + recomendações
│   └── reporter.ts       # Markdown/HTML/CSV generation
├── SKILL.md              # Esta skill
├── package.json
├── tsconfig.json
└── README.md
```

## Licença

MIT - Use livremente, inclusive comercialmente.