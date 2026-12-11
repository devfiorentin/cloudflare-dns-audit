import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { CloudflareClient, createClientFromEnv } from "./cloudflare-client.js";
import { PublicDnsResolver } from "./dns-resolver.js";
import { DnsAnalyzer } from "./analyzer.js";
import { generateMarkdownReport, generateHtmlReport, generateCsvReport } from "./reporter.js";
import type {
  AuditResult,
  AuditRecordResult,
  McpConfig,
  CloudflareRecord,
} from "./types.js";

// Declarações de tipo para MCP SDK (evita erro de tipos implícitos)
interface ToolParams {
  accountId?: string;
  perPage?: number;
  zoneId: string;
  zoneName?: string;
  options?: any;
  recordId: string;
  zones: Array<{ zoneId: string; zoneName?: string }>;
  format: "markdown" | "html" | "csv";
}

const VERSION = "1.0.0";

/** Configuração do servidor */
let config: McpConfig;
let cfClient: CloudflareClient;
let dnsResolver: PublicDnsResolver;
let analyzer: DnsAnalyzer;

/** Inicializa componentes */
async function initialize() {
  config = {
    cloudflareApiToken: process.env.CLOUDFLARE_API_TOKEN ?? "",
    cloudflareAccountId: process.env.CLOUDFLARE_ACCOUNT_ID,
    defaultResolvers: (process.env.DNS_RESOLVERS ?? "1.1.1.1,8.8.8.8,9.9.9.9").split(","),
    timeoutMs: parseInt(process.env.DNS_TIMEOUT_MS ?? "5000"),
    maxConcurrent: parseInt(process.env.MAX_CONCURRENT ?? "10"),
    httpCheckEnabled: process.env.HTTP_CHECK_ENABLED === "true",
    httpCheckTimeoutMs: parseInt(process.env.HTTP_CHECK_TIMEOUT_MS ?? "3000"),
  };

  if (!config.cloudflareApiToken) {
    console.error("❌ CLOUDFLARE_API_TOKEN não configurado");
    console.error("   Crie um token em: https://dash.cloudflare.com/profile/api-tokens");
    console.error("   Permissões necessárias: Zone:DNS:Read, Zone:Zone:Read");
    process.exit(1);
  }

  cfClient = new CloudflareClient(config);
  dnsResolver = new PublicDnsResolver(config.defaultResolvers, config.timeoutMs);
  analyzer = new DnsAnalyzer(config.httpCheckEnabled, config.httpCheckTimeoutMs);

  // Valida token
  const validation = await cfClient.validateToken();
  if (!validation.valid) {
    console.error("❌ Token inválido:", validation.error);
    process.exit(1);
  }

  console.error(`✅ Cloudflare DNS Audit MCP Server v${VERSION} iniciado`);
  console.error(`   Resolvers: ${config.defaultResolvers.join(", ")}`);
  console.error(`   HTTP Check: ${config.httpCheckEnabled ? "Ativado" : "Desativado"}`);
}

/** Audita uma zona completa */
async function auditZone(zoneId: string, zoneName?: string, options?: any) {
  const startTime = Date.now();

  // Busca zona se não passou nome
  let zone = zoneName ? { id: zoneId, name: zoneName } : await cfClient.getZone(zoneId);
  const actualZoneName = zone.name;

  // Lista todos os registros
  const records = await cfClient.listAllRecords(zoneId);

  // Filtra por tipo se especificado
  let filteredRecords = records;
  if (options?.onlyTypes?.length) {
    filteredRecords = records.filter(r => options.onlyTypes.includes(r.type));
  }

  // Filtra proxied se especificado
  if (options?.includeProxied === false) {
    filteredRecords = filteredRecords.filter(r => !r.proxied);
  }

  console.error(`📋 Auditando ${actualZoneName} (${filteredRecords.length} registros)...`);

  // Resolve em paralelo com controle de concorrência
  const results: AuditRecordResult[] = [];
  const concurrency = config.maxConcurrent;

  for (let i = 0; i < filteredRecords.length; i += concurrency) {
    const batch = filteredRecords.slice(i, i + concurrency);
    const batchResults = await Promise.all(
      batch.map(async (record) => {
        const resolution = await dnsResolver.resolve(record, options?.followCname ?? true);
        return analyzer.analyze(record, resolution);
      })
    );
    results.push(...batchResults);
    console.error(`   Progresso: ${Math.min(i + concurrency, filteredRecords.length)}/${filteredRecords.length}`);
  }

  const summary = analyzer.generateSummary(zoneId, actualZoneName, results, Date.now() - startTime);

  return {
    summary,
    records: results,
    metadata: {
      toolVersion: VERSION,
      cloudflareApiVersion: "v4",
      dnsResolversUsed: config.defaultResolvers,
      options: {
        checkHttp: config.httpCheckEnabled,
        followCname: options?.followCname ?? true,
        checkPublicDns: options?.checkPublicDns ?? true,
        customResolvers: options?.customResolvers,
      },
    },
  } satisfies AuditResult;
}

/** Cria servidor MCP */
const server = new McpServer({
  name: "cloudflare-dns-audit",
  version: VERSION,
});

// Tool: list_zones - Lista zonas disponíveis
server.tool(
  "list_zones",
  "Lista todas as zonas (domínios) acessíveis pelo token Cloudflare configurado",
  {
    accountId: z.string().optional().describe("Account ID específico (opcional)"),
    perPage: z.number().default(50).describe("Quantidade por página"),
  },
  async (params: { accountId?: string; perPage?: number }) => {
    const zones = await cfClient.listZones({ accountId: params.accountId, perPage: params.perPage });
    return {
      content: [{
        type: "text",
        text: zones.map(z => `- **${z.name}** (ID: \`${z.id}\`, Status: ${z.status}, Plan: ${z.plan?.name})`).join("\n"),
      }],
    };
  }
);

// Tool: audit_zone - Auditoria completa de uma zona
server.tool(
  "audit_zone",
  "Executa auditoria completa de DNS em uma zona Cloudflare, validando cada registro contra DNS público",
  {
    zoneId: z.string().describe("Zone ID do domínio no Cloudflare (ex: abc123...)"),
    zoneName: z.string().optional().describe("Nome do domínio (opcional, para validação)"),
    options: z.object({
      checkHttp: z.boolean().default(false).describe("Verificar se HTTP/HTTPS responde no IP"),
      followCname: z.boolean().default(true).describe("Seguir cadeia de CNAME até o IP final"),
      checkPublicDns: z.boolean().default(true).describe("Comparar Cloudflare com DNS público autoritativo"),
      customResolvers: z.array(z.string()).optional().describe("Resolvers DNS customizados (ex: ['1.1.1.1', '8.8.8.8'])"),
      onlyTypes: z.array(z.enum(["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA"])).optional().describe("Filtrar apenas estes tipos"),
      includeProxied: z.boolean().default(true).describe("Incluir registros com proxy (orange cloud)"),
    }).optional(),
  },
  async (params: { zoneId: string; zoneName?: string; options?: any }) => {
    const result = await auditZone(params.zoneId, params.zoneName, params.options);
    const markdown = generateMarkdownReport(result);
    return {
      content: [
        { type: "text", text: markdown },
        { type: "text", text: `\n---\n**Resumo JSON:**\n\`\`\`json\n${JSON.stringify(result.summary, null, 2)}\n\`\`\`` },
      ],
    };
  }
);

// Tool: get_record - Detalhes de um registro específico
server.tool(
  "get_record",
  "Busca detalhes de um registro DNS específico na zona",
  {
    zoneId: z.string().describe("Zone ID"),
    recordId: z.string().describe("Record ID"),
  },
  async (params: { zoneId: string; recordId: string }) => {
    const record = await cfClient.getRecord(params.zoneId, params.recordId);
    const resolution = await dnsResolver.resolve(record, true);
    const analysis = analyzer.analyze(record, resolution);

    return {
      content: [{
        type: "text",
        text: `## Registro: ${record.name === "@" ? record.zone_name : `${record.name}.${record.zone_name}`}\n\n` +
          `**Tipo:** ${record.type}\n` +
          `**Valor:** \`${record.content}\`\n` +
          `**TTL:** ${record.ttl}s\n` +
          `**Proxy:** ${record.proxied ? "🟠 Ativo" : "🔓 DNS Only"}\n` +
          `**ID:** \`${record.id}\`\n` +
          (record.comment ? `**Comentário:** ${record.comment}\n` : "") +
          `\n**Resolução Pública:** ${resolution.resolved ? "✅ OK" : "❌ Falhou"} (${resolution.errorCode ?? "OK"})\n` +
          (resolution.answers ? `\n**Respostas:**\n${resolution.answers.map(a => `- ${a.type}: \`${a.value}\` (TTL: ${a.ttl})`).join("\n")}` : "") +
          (resolution.cnameChain ? `\n**Cadeia CNAME:** ${resolution.cnameChain.join(" → ")}` : "") +
          `\n\n**Classificação:** ${analysis.classification} (${analysis.severity})\n` +
          `\n**Detalhes:** ${analysis.details}\n` +
          (analysis.recommendations.length > 0 ? `\n**Recomendações:**\n${analysis.recommendations.map(r => `- ${r}`).join("\n")}` : ""),
      }],
    };
  }
);

// Tool: bulk_check - Auditoria em lote de múltiplas zonas
server.tool(
  "bulk_check",
  "Executa auditoria em múltiplas zonas de uma vez (útil para agências/consultores)",
  {
    zones: z.array(z.object({
      zoneId: z.string(),
      zoneName: z.string().optional(),
    })).describe("Lista de zonas para auditar"),
    options: z.object({
      checkHttp: z.boolean().default(false),
      followCname: z.boolean().default(true),
      checkPublicDns: z.boolean().default(true),
      customResolvers: z.array(z.string()).optional(),
      onlyTypes: z.array(z.enum(["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA"])).optional(),
      includeProxied: z.boolean().default(true),
    }).optional(),
  },
  async (params: { zones: Array<{ zoneId: string; zoneName?: string }>; options?: any }) => {
    const results = [];
    for (const zone of params.zones) {
      try {
        const result = await auditZone(zone.zoneId, zone.zoneName, params.options);
        results.push({ zone: zone.zoneName ?? zone.zoneId, success: true, result });
      } catch (error: any) {
        results.push({ zone: zone.zoneName ?? zone.zoneId, success: false, error: error.message });
      }
    }

    const successful = results.filter((r): r is { zone: string; success: true; result: any } => r.success);
    const failed = results.filter((r): r is { zone: string; success: false; error: string } => !r.success);

    let text = `# 📦 Auditoria em Lote (${params.zones.length} zonas)\n\n`;
    text += `✅ Sucesso: ${successful.length} | ❌ Falharam: ${failed.length}\n\n`;

    for (const r of successful) {
      text += `## ${r.zone}\n`;
      text += `- Registros: ${r.result.summary.totalRecords}\n`;
      text += `- Críticos: ${r.result.summary.bySeverity.CRITICAL} | Altos: ${r.result.summary.bySeverity.HIGH}\n`;
      text += `- Válidos: ${r.result.summary.validRecords}\n\n`;
    }

    if (failed.length > 0) {
      text += "## Falhas\n";
      for (const f of failed) {
        text += `- **${f.zone}**: ${f.error}\n`;
      }
    }

    return { content: [{ type: "text", text }] };
  }
);

// Tool: export_report - Exporta relatório em diferentes formatos
server.tool(
  "export_report",
  "Exporta o último relatório de auditoria em Markdown, HTML ou CSV",
  {
    format: z.enum(["markdown", "html", "csv"]).describe("Formato de saída"),
    zoneId: z.string().describe("Zone ID da auditoria"),
    zoneName: z.string().optional().describe("Nome da zona (opcional)"),
    options: z.object({
      checkHttp: z.boolean().default(false),
      followCname: z.boolean().default(true),
      checkPublicDns: z.boolean().default(true),
      customResolvers: z.array(z.string()).optional(),
      onlyTypes: z.array(z.enum(["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA"])).optional(),
      includeProxied: z.boolean().default(true),
    }).optional(),
  },
  async (params: { format: "markdown" | "html" | "csv"; zoneId: string; zoneName?: string; options?: any }) => {
    const result = await auditZone(params.zoneId, params.zoneName, params.options);

    let content: string;
    let mimeType: string;
    let extension: string;

    switch (params.format) {
      case "markdown":
        content = generateMarkdownReport(result);
        mimeType = "text/markdown";
        extension = "md";
        break;
      case "html":
        content = generateHtmlReport(result);
        mimeType = "text/html";
        extension = "html";
        break;
      case "csv":
        content = generateCsvReport(result);
        mimeType = "text/csv";
        extension = "csv";
        break;
      default:
        throw new Error(`Formato inválido: ${params.format}`);
    }

    const fileName = `dns-audit-${params.zoneName ?? params.zoneId}-${new Date().toISOString().split("T")[0]}.${extension}`;

    return {
      content: [
        { type: "text", text: `Relatório ${params.format.toUpperCase()} gerado: ${fileName}` },
        { type: "resource", resource: { uri: `file://${fileName}`, mimeType, text: content } },
      ],
    };
  }
);

// Resource: config - Configuração atual
server.resource(
  "config",
  "config://current",
  { description: "Configuração atual do servidor" },
  async () => ({
    contents: [{
      uri: "config://current",
      mimeType: "application/json",
      text: JSON.stringify({
        version: VERSION,
        resolvers: config.defaultResolvers,
        timeoutMs: config.timeoutMs,
        maxConcurrent: config.maxConcurrent,
        httpCheckEnabled: config.httpCheckEnabled,
        accountId: config.cloudflareAccountId ?? "default",
      }, null, 2),
    }],
  })
);

// Inicia servidor
async function main() {
  await initialize();

  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error) => {
  console.error("❌ Erro fatal:", error);
  process.exit(1);
});