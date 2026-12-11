import { z } from "zod";

/** Tipos de registro DNS suportados */
export const DnsRecordTypeSchema = z.enum([
  "A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA", "DS", "TLSA",
  "PTR", "SOA", "SPF", "URI", "HTTPS", "SVCB"
]);
export type DnsRecordType = z.infer<typeof DnsRecordTypeSchema>;

/** Registro DNS do Cloudflare */
export const CloudflareRecordSchema = z.object({
  id: z.string(),
  zone_id: z.string(),
  zone_name: z.string(),
  name: z.string(),
  type: DnsRecordTypeSchema,
  content: z.string(),
  ttl: z.number().int().nonnegative(),
  priority: z.number().int().nullable().optional(),
  proxied: z.boolean().optional(),
  comment: z.string().nullable().optional(),
  tags: z.array(z.string()).optional(),
  meta: z.object({
    auto_added: z.boolean().optional(),
    managed_by_apps: z.boolean().optional(),
    managed_by_argo_tunnel: z.boolean().optional(),
  }).optional(),
  created_on: z.string().datetime(),
  modified_on: z.string().datetime(),
});
export type CloudflareRecord = z.infer<typeof CloudflareRecordSchema>;

/** Resultado da resolução DNS pública */
export const DnsResolutionResultSchema = z.object({
  record: CloudflareRecordSchema,
  resolved: z.boolean(),
  answers: z.array(z.object({
    type: z.string(),
    value: z.string(),
    ttl: z.number(),
  })).optional(),
  error: z.string().nullable(),
  errorCode: z.string().nullable(), // NXDOMAIN, SERVFAIL, REFUSED, TIMEOUT, etc
  responseTimeMs: z.number(),
  authoritative: z.boolean().optional(),
  cnameChain: z.array(z.string()).optional(), // Para CNAME, segue a cadeia
});
export type DnsResolutionResult = z.infer<typeof DnsResolutionResultSchema>;

/** Classificação do registro */
export const RecordClassificationSchema = z.enum([
  "VALID",           // Resolve corretamente
  "NXDOMAIN",        // Domínio não existe
  "SERVFAIL",        // Erro do servidor DNS
  "REFUSED",         // Recusado
  "TIMEOUT",         // Timeout na resolução
  "CNAME_LOOP",      // Loop de CNAME
  "CNAME_DANGLING",  // CNAME aponta para inexistente
  "ORPHANED",        // Registro órfão (ex: _acme-challenge velho, wildcards parking)
  "PARKING",         // Aponta para parking/placeholder
  "STALE",           // IP/serviço não responde mais (HTTP check opcional)
  "MISMATCH",        // Cloudflare diz uma coisa, público resolve outra
  "WARNING",         // Aviso (TTL muito baixo, proxied desnecessário, etc)
]);
export type RecordClassification = z.infer<typeof RecordClassificationSchema>;

/** Resultado final da auditoria por registro */
export const AuditRecordResultSchema = z.object({
  record: CloudflareRecordSchema,
  resolution: DnsResolutionResultSchema,
  classification: RecordClassificationSchema,
  severity: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]),
  details: z.string(),
  recommendations: z.array(z.string()),
  publicResolutionMatch: z.boolean(), // Cloudflare == público?
});
export type AuditRecordResult = z.infer<typeof AuditRecordResultSchema>;

/** Resumo da auditoria */
export const AuditSummarySchema = z.object({
  zoneId: z.string(),
  zoneName: z.string(),
  totalRecords: z.number(),
  byClassification: z.record(RecordClassificationSchema, z.number()),
  bySeverity: z.record(z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]), z.number()),
  criticalIssues: z.number(),
  warnings: z.number(),
  validRecords: z.number(),
  scanDurationMs: z.number(),
  scannedAt: z.string().datetime(),
});
export type AuditSummary = z.infer<typeof AuditSummarySchema>;

/** Resultado completo da auditoria */
export const AuditResultSchema = z.object({
  summary: AuditSummarySchema,
  records: z.array(AuditRecordResultSchema),
  metadata: z.object({
    toolVersion: z.string(),
    cloudflareApiVersion: z.string().optional(),
    dnsResolversUsed: z.array(z.string()),
    options: z.object({
      checkHttp: z.boolean(),
      followCname: z.boolean(),
      checkPublicDns: z.boolean(),
      customResolvers: z.array(z.string()).optional(),
    }),
  }),
});
export type AuditResult = z.infer<typeof AuditResultSchema>;

/** Configuração do servidor MCP */
export const McpConfigSchema = z.object({
  cloudflareApiToken: z.string().min(1, "CLOUDFLARE_API_TOKEN é obrigatório"),
  cloudflareAccountId: z.string().optional(),
  defaultResolvers: z.array(z.string()).default(["1.1.1.1", "8.8.8.8", "9.9.9.9"]),
  timeoutMs: z.number().default(5000),
  maxConcurrent: z.number().default(10),
  httpCheckEnabled: z.boolean().default(false),
  httpCheckTimeoutMs: z.number().default(3000),
});
export type McpConfig = z.infer<typeof McpConfigSchema>;

/** Parâmetros das ferramentas MCP */
export const AuditZoneParamsSchema = z.object({
  zoneId: z.string().describe("Zone ID do domínio no Cloudflare (ex: abc123...)"),
  zoneName: z.string().optional().describe("Nome do domínio (opcional, para validação)"),
  options: z.object({
    checkHttp: z.boolean().default(false).describe("Verificar se HTTP/HTTPS responde"),
    followCname: z.boolean().default(true).describe("Seguir cadeia de CNAME"),
    checkPublicDns: z.boolean().default(true).describe("Comparar com DNS público"),
    customResolvers: z.array(z.string()).optional().describe("Resolvers DNS customizados"),
    onlyTypes: z.array(DnsRecordTypeSchema).optional().describe("Filtrar por tipos específicos"),
    includeProxied: z.boolean().default(true).describe("Incluir registros proxied (orange cloud)"),
  }).optional(),
});

export const ListZonesParamsSchema = z.object({
  accountId: z.string().optional().describe("Account ID (opcional, usa o padrão)"),
  perPage: z.number().default(50).describe("Quantidade por página"),
});

export const GetRecordParamsSchema = z.object({
  zoneId: z.string(),
  recordId: z.string(),
});

export const BulkCheckParamsSchema = z.object({
  zones: z.array(z.object({
    zoneId: z.string(),
    zoneName: z.string().optional(),
  })),
  options: AuditZoneParamsSchema.shape.options,
});