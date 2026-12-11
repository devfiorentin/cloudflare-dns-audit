import type {
  CloudflareRecord,
  DnsResolutionResult,
  AuditRecordResult,
  RecordClassification,
  AuditSummary,
  AuditResult,
} from "./types";

/** Padrões conhecidos de parking/placeholder */
const PARKING_PATTERNS = [
  /parking/i,
  /placeholder/i,
  /coming.?soon/i,
  /under.?construction/i,
  /defaultwebpage/i,
  /webparking/i,
  /domainparking/i,
  /sedoparking/i,
  /bodis/i,
  /parked/i,
  /dnsmadeeasy/i,
  /cloudflare.*parking/i,
];

/** Padrões de registros órfãos/automáticos velhos */
const ORPHAN_PATTERNS = [
  /^_acme-challenge(\.|$)/,       // ACME challenges velhos
  // _dmarc removido - tratado no WARNING check para policy=none
  /^\*(\.|$)/,                    // Wildcards genéricos
  /^autoconfig(\.|$)/,            // Autoconfig antigo
  /^autodiscover(\.|$)/,          // Autodiscover antigo
  /^mail(\.|$)/,                  // mail. sem MX
  /^webmail(\.|$)/,               // webmail antigo
  /^ftp(\.|$)/,                   // FTP antigo
  /^cpanel(\.|$)/,                // cPanel proxy
  /^whm(\.|$)/,                   // WHM proxy
  /^webdisk(\.|$)/,               // WebDAV
  /^cpcalendars(\.|$)/,           // cPanel calendars
  /^cpcontacts(\.|$)/,            // cPanel contacts
];

/** IPs conhecidos de parking/placeholder */
const PARKING_IPS = new Set([
  "192.0.2.1",      // TEST-NET-1
  "198.51.100.1",   // TEST-NET-2
  "203.0.113.1",    // TEST-NET-3
  "104.16.0.1",     // Cloudflare parking
  "104.16.0.2",
  "172.67.0.1",
  "172.67.0.2",
]);

/** Analisador principal */
export class DnsAnalyzer {
  private httpCheckEnabled: boolean;
  private httpTimeoutMs: number;

  constructor(httpCheckEnabled = false, httpTimeoutMs = 3000) {
    this.httpCheckEnabled = httpCheckEnabled;
    this.httpTimeoutMs = httpTimeoutMs;
  }

  /** Analisa um único registro */
  analyze(record: CloudflareRecord, resolution: DnsResolutionResult): AuditRecordResult {
    const classification = this.classify(record, resolution);
    const severity = this.getSeverity(classification);
    const details = this.generateDetails(record, resolution, classification);
    const recommendations = this.generateRecommendations(record, resolution, classification);
    const publicResolutionMatch = this.checkPublicMatch(record, resolution);

    return {
      record,
      resolution,
      classification,
      severity,
      details,
      recommendations,
      publicResolutionMatch,
    };
  }

  /** Classifica o registro baseado na resolução e padrões */
  private classify(record: CloudflareRecord, resolution: DnsResolutionResult): RecordClassification {
    // 1. Erro de resolução DNS
    if (!resolution.resolved) {
      switch (resolution.errorCode) {
        case "NXDOMAIN": return "NXDOMAIN";
        case "SERVFAIL": return "SERVFAIL";
        case "REFUSED": return "REFUSED";
        case "TIMEOUT": return "TIMEOUT";
        case "CNAME_LOOP": return "CNAME_LOOP";
        case "CNAME_DANGLING": return "CNAME_DANGLING";
        default: return "NXDOMAIN";
      }
    }

    // 2. Verifica padrões de registros órfãos (mais específico que parking)
    if (this.isOrphaned(record)) {
      return "ORPHANED";
    }

    // 3. Verifica se aponta para parking/placeholder
    if (this.isParking(record, resolution)) {
      return "PARKING";
    }

    // 4. Verifica mismatch Cloudflare vs público
    if (!this.checkPublicMatch(record, resolution)) {
      return "MISMATCH";
    }

    // 5. Verifica avisos (TTL muito baixo, proxied desnecessário, etc)
    const warnings = this.checkWarnings(record, resolution);
    if (warnings.length > 0) {
      return "WARNING";
    }

    // 6. HTTP check opcional - serviço não responde
    if (this.httpCheckEnabled && this.isStale(record, resolution)) {
      return "STALE";
    }

    return "VALID";
  }

  /** Verifica se é parking/placeholder */
  private isParking(record: CloudflareRecord, resolution: DnsResolutionResult): boolean {
    // Verifica nome
    const name = record.name.toLowerCase();
    if (PARKING_PATTERNS.some(p => p.test(name))) return true;

    // Verifica IPs de parking nas respostas
    if (resolution.answers) {
      for (const ans of resolution.answers) {
        if (ans.type === "A" || ans.type === "AAAA") {
          if (PARKING_IPS.has(ans.value)) return true;
        }
        if (ans.type === "CNAME") {
          if (PARKING_PATTERNS.some(p => p.test(ans.value.toLowerCase()))) return true;
        }
      }
    }

    // Verifica content do registro Cloudflare
    if (PARKING_PATTERNS.some(p => p.test(record.content.toLowerCase()))) return true;
    if (PARKING_IPS.has(record.content)) return true;

    return false;
  }

  /** Verifica se é registro órfão/lixo */
  private isOrphaned(record: CloudflareRecord): boolean {
    const name = record.name.toLowerCase();
    return ORPHAN_PATTERNS.some(p => p.test(name));
  }

  /** Verifica mismatch entre Cloudflare e DNS público */
  private checkPublicMatch(record: CloudflareRecord, resolution: DnsResolutionResult): boolean {
    if (!resolution.resolved || !resolution.answers) return false;

    const cfContent = record.content.toLowerCase().replace(/\.$/, "");
    const cfType = record.type;

    // Para registros proxied, o conteúdo no Cloudflare é o IP do proxy
    // Não comparamos nesses casos
    if (record.proxied) return true;

    for (const ans of resolution.answers) {
      if (ans.type === cfType) {
        const publicValue = ans.value.toLowerCase().replace(/\.$/, "");
        if (publicValue === cfContent) return true;
      }
      // CNAME pode resolver para A/AAAA
      if (cfType === "CNAME" && (ans.type === "A" || ans.type === "AAAA")) {
        // CNAME aponta para algo que resolve - OK
        return true;
      }
    }

    return false;
  }

  /** Verifica avisos de configuração */
  private checkWarnings(record: CloudflareRecord, resolution: DnsResolutionResult): string[] {
    const warnings: string[] = [];

    // TTL muito baixo (< 300s = 5 min)
    if (record.ttl > 0 && record.ttl < 300) {
      warnings.push(`TTL muito baixo (${record.ttl}s) - aumenta carga DNS`);
    }

    // Proxied em registro que não precisa (ex: TXT, MX, SRV)
    if (record.proxied && ["TXT", "MX", "SRV", "CAA", "NS", "SOA"].includes(record.type)) {
      warnings.push(`Registro ${record.type} com proxy (orange cloud) - desnecessário`);
    }

    // CNAME na raiz (@) - não permitido por RFC
    if (record.name === "@" && record.type === "CNAME") {
      warnings.push("CNAME na raiz (@) - viola RFC, use A/AAAA ou CNAME flattening");
    }

    // MX apontando para CNAME - não recomendado
    if (record.type === "MX" && record.content.includes(".")) {
      // Verifica se o target é CNAME (precisaria resolver)
      warnings.push("MX apontando para hostname - verifique se não é CNAME");
    }

    // SPF em TXT (deprecated, use tipo SPF)
    if (record.type === "TXT" && record.content.startsWith("v=spf1")) {
      warnings.push("SPF em TXT - considere usar tipo SPF dedicado");
    }

    // DMARC policy none
    if (record.name === "_dmarc" && record.type === "TXT" && record.content.includes("p=none")) {
      warnings.push("DMARC policy=none - apenas monitoramento, sem proteção");
    }

    return warnings;
  }

  /** Verifica se serviço HTTP está down (opcional) */
  private isStale(record: CloudflareRecord, resolution: DnsResolutionResult): boolean {
    // Placeholder - implementação real faria HTTP request
    // Por enquanto retorna false
    return false;
  }

  /** Determina severidade baseada na classificação */
  private getSeverity(classification: RecordClassification): "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" {
    switch (classification) {
      case "NXDOMAIN":
      case "SERVFAIL":
      case "CNAME_LOOP":
      case "CNAME_DANGLING":
        return "CRITICAL";
      case "REFUSED":
      case "TIMEOUT":
      case "MISMATCH":
        return "HIGH";
      case "PARKING":
      case "ORPHANED":
        return "MEDIUM";
      case "STALE":
        return "MEDIUM";
      case "WARNING":
        return "LOW";
      case "VALID":
      default:
        return "INFO";
    }
  }

  /** Gera detalhes legíveis */
  private generateDetails(record: CloudflareRecord, resolution: DnsResolutionResult, classification: RecordClassification): string {
    const fqdn = record.name === "@" ? record.zone_name : `${record.name}.${record.zone_name}`;
    const proxyStatus = record.proxied ? "🟠 Proxied" : "🔓 DNS Only";

    switch (classification) {
      case "VALID":
        return `${fqdn} (${record.type}) → ${record.content} [${proxyStatus}] ✓ Resolve corretamente`;
      case "NXDOMAIN":
        return `${fqdn} (${record.type}) → ${record.content} [${proxyStatus}] ✗ NXDOMAIN - domínio não existe`;
      case "CNAME_DANGLING":
        return `${fqdn} (CNAME) → ${record.content} [${proxyStatus}] ✗ CNAME dangling - alvo não resolve`;
      case "CNAME_LOOP":
        return `${fqdn} (CNAME) → ${record.content} [${proxyStatus}] ✗ Loop de CNAME detectado: ${resolution.cnameChain?.join(" → ")}`;
      case "PARKING":
        return `${fqdn} (${record.type}) → ${record.content} [${proxyStatus}] ⚠ Aponta para parking/placeholder`;
      case "ORPHANED":
        return `${fqdn} (${record.type}) → ${record.content} [${proxyStatus}] 🗑 Registro órfão/legacy detectado`;
      case "MISMATCH":
        return `${fqdn} (${record.type}) → ${record.content} [${proxyStatus}] ⚠ Cloudflare ≠ DNS público`;
      case "WARNING":
        const warns = this.checkWarnings(record, resolution);
        return `${fqdn} (${record.type}) → ${record.content} [${proxyStatus}] ⚠ ${warns.join("; ")}`;
      default:
        return `${fqdn} (${record.type}) → ${record.content} [${proxyStatus}] ${resolution.error ?? "Erro desconhecido"}`;
    }
  }

  /** Gera recomendações acionáveis */
  private generateRecommendations(record: CloudflareRecord, resolution: DnsResolutionResult, classification: RecordClassification): string[] {
    const recs: string[] = [];

    switch (classification) {
      case "NXDOMAIN":
      case "CNAME_DANGLING":
        recs.push("Remova o registro - o destino não existe mais");
        recs.push("Se era para um serviço migrado, atualize para o novo destino");
        break;
      case "CNAME_LOOP":
        recs.push("Corrija o loop de CNAME - aponte para um A/AAAA final");
        break;
      case "PARKING":
        recs.push("Remova se não estiver usando - aponta para página de parking");
        recs.push("Se intencional, adicione comentário no Cloudflare explicando o motivo");
        break;
      case "ORPHANED":
        recs.push("Remova registro legacy - não serve mais para nada");
        recs.push("Verifique se _acme-challenge foi limpo após emissão de certificado");
        break;
      case "MISMATCH":
        recs.push("Sincronize: atualize no Cloudflare para refletir o DNS autoritativo");
        recs.push("Verifique se há propagação pendente (até 48h para NS)");
        break;
      case "WARNING":
        recs.push(...this.checkWarnings(record, resolution).map(w => `Corrija: ${w}`));
        break;
      case "STALE":
        recs.push("Verifique se o serviço está online - HTTP check falhou");
        break;
    }

    // Recomendações gerais
    if (record.proxied && ["TXT", "MX", "SRV", "CAA", "NS", "SOA"].includes(record.type)) {
      recs.push("Desative proxy (orange cloud) para este tipo de registro");
    }

    if (record.ttl > 0 && record.ttl < 300) {
      recs.push("Aumente TTL para ≥ 300s (5 min) para reduzir carga DNS");
    }

    if (!record.comment && classification !== "VALID") {
      recs.push("Adicione comentário no Cloudflare documentando o propósito");
    }

    return recs;
  }

  /** Gera resumo da auditoria */
  generateSummary(zoneId: string, zoneName: string, results: AuditRecordResult[], scanDurationMs: number): AuditSummary {
    const byClassification: Record<RecordClassification, number> = {
      VALID: 0, NXDOMAIN: 0, SERVFAIL: 0, REFUSED: 0, TIMEOUT: 0,
      CNAME_LOOP: 0, CNAME_DANGLING: 0, ORPHANED: 0, PARKING: 0,
      STALE: 0, MISMATCH: 0, WARNING: 0,
    };

    const bySeverity: Record<"CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO", number> = {
      CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0,
    };

    for (const r of results) {
      byClassification[r.classification]++;
      bySeverity[r.severity]++;
    }

    return {
      zoneId,
      zoneName,
      totalRecords: results.length,
      byClassification,
      bySeverity,
      criticalIssues: bySeverity.CRITICAL + bySeverity.HIGH,
      warnings: bySeverity.MEDIUM + bySeverity.LOW,
      validRecords: byClassification.VALID,
      scanDurationMs,
      scannedAt: new Date().toISOString(),
    };
  }
}