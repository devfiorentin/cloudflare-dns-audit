# Cloudflare DNS Audit 🔍

> **MCP Server + CLI** para auditoria completa de registros DNS no Cloudflare. Identifica registros inválidos (NXDOMAIN, SERVFAIL), CNAMEs quebrados, parking pages, registros órfãos/legacy e mismatches entre Cloudflare e DNS público.

[![npm version](https://img.shields.io/npm/v/cloudflare-dns-audit.svg)](https://www.npmjs.com/package/cloudflare-dns-audit)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Node.js](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](https://nodejs.org)
[![GitHub](https://img.shields.io/github/stars/devfiorentin/cloudflare-dns-audit?style=social)](https://github.com/devfiorentin/cloudflare-dns-audit)

---

## 🎯 O que faz

| Problema | Detecta? |
|----------|----------|
| **NXDOMAIN** - Domínio não existe | ✅ |
| **SERVFAIL/REFUSED/TIMEOUT** - Erros DNS | ✅ |
| **CNAME Dangling** - Aponta para inexistente | ✅ |
| **CNAME Loop** - Loop infinito | ✅ |
| **Parking/Placeholder** - Páginas de estacionamento | ✅ |
| **Registros Órfãos** - `_acme-challenge`, wildcards velhos, `autoconfig`, etc | ✅ |
| **Mismatch** - Cloudflare ≠ DNS autoritativo | ✅ |
| **Avisos Config** - TTL baixo, proxy desnecessário, CNAME na raiz | ✅ |

---

## 🚀 Instalação Rápida

### Como MCP Server (recomendado para uso com Claude, Cursor, VS Code)

```bash
# Instala globalmente
npm install -g cloudflare-dns-audit

# Ou usa direto com npx
npx cloudflare-dns-audit
```

**Configure no seu `mcp.json` (Claude Desktop, Cursor, etc):**

```json
{
  "mcpServers": {
    "cloudflare-dns-audit": {
      "command": "npx",
      "args": ["cloudflare-dns-audit"],
      "env": {
        "CLOUDFLARE_API_TOKEN": "seu-token-aqui",
        "DNS_RESOLVERS": "1.1.1.1,8.8.8.8,9.9.9.9"
      }
    }
  }
}
```

### Como CLI Standalone

```bash
# Instala
npm install -g cloudflare-dns-audit

# Ou roda direto
npx cloudflare-dns-audit audit exemplo.com
```

---

## 🔐 Configuração do Token Cloudflare

1. Acesse: https://dash.cloudflare.com/profile/api-tokens
2. Clique em **Create Token** → **Custom token**
3. Permissões necessárias:
   - **Zone** → **DNS** → **Read**
   - **Zone** → **Zone** → **Read**
4. Zone Resources: **All zones** (ou específicas)
5. Copie o token e use como `CLOUDFLARE_API_TOKEN`

```bash
export CLOUDFLARE_API_TOKEN="cf_xxxxxxxxxxxxxxxxxxxxxxxx"
export CLOUDFLARE_ACCOUNT_ID="seu-account-id"  # opcional
```

---

## 📖 Uso como CLI

```bash
# Auditoria básica
cf-dns-audit audit exemplo.com

# Auditoria por Zone ID
cf-dns-audit audit abc123def456 -n exemplo.com

# Salva relatório HTML bonito
cf-dns-audit audit exemplo.com -o relatorio.html -f html

# Salva CSV para planilha
cf-dns-audit audit exemplo.com -o relatorio.csv -f csv

# Filtra apenas A e CNAME, ignora proxied
cf-dns-audit audit exemplo.com --only-types A,CNAME --no-proxied

# Lista zonas disponíveis
cf-dns-audit list-zones

# Verifica registro específico
cf-dns-audit check-record exemplo.com record-id-abc

# Auditoria em lote (agências/consultores)
cf-dns-audit bulk zone1:site1.com zone2:site2.com -o ./relatorios -f html

# Valida token
cf-dns-audit validate-token
```

---

## 🤖 Uso como MCP Server (Ferramentas Disponíveis)

Após configurar no seu cliente MCP, você tem estas ferramentas:

| Ferramenta | Descrição |
|------------|-----------|
| `list_zones` | Lista todas as zonas acessíveis pelo token |
| `audit_zone` | Auditoria completa de uma zona |
| `get_record` | Detalhes de um registro específico |
| `bulk_check` | Auditoria em lote de múltiplas zonas |
| `export_report` | Exporta relatório em Markdown/HTML/CSV |

### Exemplos de uso no chat:

```
"Liste minhas zonas no Cloudflare"
```

```
"Faça uma auditoria completa do domínio exemplo.com"
```

```
"Audite a zona abc123 e me gere um relatório HTML"
```

```
"Verifique o registro XYZ na zona exemplo.com"
```

```
"Faça auditoria em lote dos meus 5 domínios clientes e salve relatórios"
```

---

## 📊 Exemplo de Relatório

### Markdown (terminal/chat)
```markdown
# 📋 Auditoria DNS Cloudflare: exemplo.com

**Zone ID:** `abc123...`
**Data:** 11/12/2024, 14:30:00
**Duração:** 2.3s
**Registros totais:** 47

## 📊 Resumo Executivo

| Classificação | Quantidade | Severidade |
|---------------|------------|------------|
| ✅ VALID | 38 | 🟢 INFO |
| ❌ NXDOMAIN | 3 | 🔴 CRITICAL |
| 💔 CNAME_DANGLING | 2 | 🔴 CRITICAL |
| 🅿️ PARKING | 2 | 🟡 MEDIUM |
| 🗑 ORPHANED | 1 | 🟡 MEDIUM |
| ⚠️ WARNING | 1 | 🔵 LOW |

## 🚨 Issues Críticos
### ❌ antigo.exemplo.com (CNAME)
**Valor no Cloudflare:** `parking.provider.com`
**Status:** Não resolve (NXDOMAIN)
**Detalhes:** antigo.exemplo.com (CNAME) → parking.provider.com ✗ NXDOMAIN - domínio não existe
**Ações:**
- Remova o registro - o destino não existe mais
```

### HTML (visual bonito)
Relatório HTML responsivo com cards coloridos por severidade, tabelas ordenáveis e design limpo.

### CSV (para Excel/Planilhas)
```csv
Registro,Tipo,Valor Cloudflare,Proxy,TTL,Classificação,Severidade,Resolve Público,Erro,Código Erro,Tempo Resposta (ms),Cadeia CNAME,Detalhes,Recomendações,Match Público
"antigo.exemplo.com","CNAME","parking.provider.com","DNS Only",3600,"NXDOMAIN","CRITICAL","Não","NXDOMAIN",45,"","antigo.exemplo.com (CNAME) → parking.provider.com ✗ NXDOMAIN...","Remova o registro...","Não"
```

---

## ⚙️ Variáveis de Ambiente

| Variável | Padrão | Descrição |
|----------|--------|-----------|
| `CLOUDFLARE_API_TOKEN` | *(obrigatório)* | Token com permissão Zone:DNS:Read |
| `CLOUDFLARE_ACCOUNT_ID` | - | Account ID específico |
| `DNS_RESOLVERS` | `1.1.1.1,8.8.8.8,9.9.9.9` | Resolvers DNS públicos (comma-separated) |
| `DNS_TIMEOUT_MS` | `5000` | Timeout por query DNS |
| `MAX_CONCURRENT` | `10` | Queries paralelas máximas |
| `HTTP_CHECK_ENABLED` | `false` | Verifica HTTP/HTTPS nos IPs resolvidos |
| `HTTP_CHECK_TIMEOUT_MS` | `3000` | Timeout HTTP check |

---

## 🏗️ Arquitetura

```
┌─────────────────┐     ┌──────────────────┐     ┌─────────────────┐
│   MCP Client    │────▶│  MCP Server      │────▶│  Cloudflare API │
│ (Claude/Cursor) │     │  (this package)  │     │  (DNS Records)  │
└─────────────────┘     └────────┬─────────┘     └─────────────────┘
                                 │
                    ┌────────────┴────────────┐
                    ▼                         ▼
           ┌───────────────┐          ┌───────────────┐
           │ PublicDnsResolver    │          │ DnsAnalyzer   │
           │ (1.1.1.1, 8.8.8.8,  │          │ (Classifica,  │
           │  9.9.9.9 + fallback)│          │  Recomenda)   │
           └───────────────┘          └───────────────┘
                    │                         │
                    └────────────┬────────────┘
                                 ▼
                    ┌───────────────────────┐
                    │   Reporter            │
                    │ (Markdown/HTML/CSV)   │
                    └───────────────────────┘
```

---

## 🧪 Desenvolvimento

```bash
# Clone
git clone https://github.com/devfiorentin/cloudflare-dns-audit
cd cloudflare-dns-audit

# Instala dependências
npm install

# Build
npm run build

# Desenvolvimento (watch)
npm run dev

# CLI em dev
npm run cli -- audit exemplo.com

# Testes
npm test
```

---

## 📦 Publicação no npm

```bash
# Login no npm
npm login

# Publica
npm publish --access public

# Para beta
npm publish --tag beta --access public
```

---

## 🤝 Contribuindo

1. Fork o projeto
2. Crie branch: `git checkout -b feature/nova-funcionalidade`
3. Commit: `git commit -m 'feat: adiciona X'`
4. Push: `git push origin feature/nova-funcionalidade`
5. Abra Pull Request

---

## 📄 Licença

MIT © [@devfiorentin](https://github.com/devfiorentin)

---

## 🙏 Créditos

- [Cloudflare API](https://developers.cloudflare.com/api/)
- [Model Context Protocol](https://modelcontextprotocol.io/)
- [Node.js DNS Promises](https://nodejs.org/api/dns.html#dnspromises)

---

**Feito com ❤️ para a comunidade DevOps/Cloudflare**