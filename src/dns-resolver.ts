import { Resolver } from "node:dns/promises";
import type { DnsRecordType, DnsResolutionResult, CloudflareRecord } from "./types";

// Tipos internos para resolver problemas de tipagem do Node.js DNS
interface DnsRecordBase {
  type: string;
  value: string;
  ttl: number;
}

type AnyDnsRecord = DnsRecordBase | string | string[];

/** Resolvedor DNS público com múltiplos servidores e fallback */
export class PublicDnsResolver {
  private resolvers: Map<string, Resolver> = new Map();
  private defaultResolvers: string[];
  private timeoutMs: number;

  constructor(resolvers: string[] = ["1.1.1.1", "8.8.8.8", "9.9.9.9"], timeoutMs = 5000) {
    this.defaultResolvers = resolvers;
    this.timeoutMs = timeoutMs;

    for (const server of resolvers) {
      const resolver = new Resolver();
      resolver.setServers([server]);
      this.resolvers.set(server, resolver);
    }
  }

  /** Resolve um registro usando todos os resolvers configurados */
  async resolve(record: CloudflareRecord, followCname = true): Promise<DnsResolutionResult> {
    const fqdn = this.buildFqdn(record);
    const startTime = Date.now();

    // Para CNAME, segue a cadeia se solicitado
    if (record.type === "CNAME" && followCname) {
      return this.resolveCnameChain(fqdn, record, startTime);
    }

    // Tenta cada resolver até conseguir resposta ou esgotar
    let lastError: Error | null = null;
    const triedResolvers: string[] = [];

    for (const [server, resolver] of this.resolvers) {
      triedResolvers.push(server);
      try {
        const answers = await this.queryWithTimeout(resolver, fqdn, record.type);
        return {
          record,
          resolved: true,
          answers: answers.map(a => ({
            type: a.type,
            value: a.value,
            ttl: a.ttl,
          })),
          error: null,
          errorCode: null,
          responseTimeMs: Date.now() - startTime,
          authoritative: false, // Não temos como saber facilmente
        };
      } catch (error: any) {
        lastError = error;
        // Se é NXDOMAIN em todos, para aqui
        if (error.code === "ENOTFOUND" || error.code === "ENODATA") {
          continue; // Tenta próximo resolver
        }
        // Outros erros, tenta próximo
      }
    }

    // Todos falharam
    return {
      record,
      resolved: false,
      answers: undefined,
      error: lastError?.message ?? "Todos os resolvers falharam",
      errorCode: this.mapErrorCode(lastError),
      responseTimeMs: Date.now() - startTime,
      authoritative: false,
    };
  }

  /** Resolve cadeia de CNAME recursivamente */
  private async resolveCnameChain(
    fqdn: string,
    originalRecord: CloudflareRecord,
    startTime: number,
    visited: Set<string> = new Set()
  ): Promise<DnsResolutionResult> {
    if (visited.has(fqdn)) {
      return {
        record: originalRecord,
        resolved: false,
        error: "CNAME loop detected",
        errorCode: "CNAME_LOOP",
        responseTimeMs: Date.now() - startTime,
        cnameChain: Array.from(visited),
      };
    }

    visited.add(fqdn);
    const chain: string[] = [fqdn];

    let currentName = fqdn;
    let currentType: DnsRecordType = "CNAME";
    let finalAnswers: DnsResolutionResult["answers"] = [];

    while (currentType === "CNAME") {
      try {
        const answers = await this.queryAnyResolver(currentName, "CNAME");
        if (answers.length === 0) {
          return {
            record: originalRecord,
            resolved: false,
            error: `CNAME dangling: ${currentName} não resolve`,
            errorCode: "CNAME_DANGLING",
            responseTimeMs: Date.now() - startTime,
            cnameChain: chain,
          };
        }

        const cnameTarget = answers[0].value.replace(/\.$/, "");
        chain.push(cnameTarget);
        currentName = cnameTarget;

        // Verifica se o alvo tem A/AAAA
        const aAnswers = await this.queryAnyResolver(cnameTarget, "A");
        const aaaaAnswers = await this.queryAnyResolver(cnameTarget, "AAAA");

        if (aAnswers.length > 0 || aaaaAnswers.length > 0) {
          finalAnswers = [
            ...aAnswers.map(a => ({ type: "A", value: a.value, ttl: a.ttl })),
            ...aaaaAnswers.map(a => ({ type: "AAAA", value: a.value, ttl: a.ttl })),
          ];
          currentType = "A"; // Para o loop
        } else {
          // Continua seguindo CNAME
          currentType = "CNAME";
        }
      } catch (error: any) {
        return {
          record: originalRecord,
          resolved: false,
          error: `Erro seguindo CNAME: ${error.message}`,
          errorCode: this.mapErrorCode(error),
          responseTimeMs: Date.now() - startTime,
          cnameChain: chain,
        };
      }
    }

    return {
      record: originalRecord,
      resolved: finalAnswers.length > 0,
      answers: finalAnswers,
      error: finalAnswers.length > 0 ? null : "CNAME chain não resolveu para IP",
      errorCode: finalAnswers.length > 0 ? null : "CNAME_DANGLING",
      responseTimeMs: Date.now() - startTime,
      cnameChain: chain,
    };
  }

  /** Consulta qualquer resolver que responda */
  private async queryAnyResolver(name: string, type: DnsRecordType) {
    let lastError: Error | null = null;

    for (const [server, resolver] of this.resolvers) {
      try {
        return await this.queryWithTimeout(resolver, name, type);
      } catch (error: any) {
        lastError = error;
        if (error.code === "ENOTFOUND" || error.code === "ENODATA") {
          continue;
        }
      }
    }

    throw lastError ?? new Error("Todos os resolvers falharam");
  }

  /** Query com timeout */
  private async queryWithTimeout(resolver: Resolver, name: string, type: DnsRecordType): Promise<Array<{ type: string; value: string; ttl: number }>> {
    const promise = (async (): Promise<AnyDnsRecord[]> => {
      switch (type) {
        case "A": return resolver.resolve4(name) as unknown as Promise<AnyDnsRecord[]>;
        case "AAAA": return resolver.resolve6(name) as unknown as Promise<AnyDnsRecord[]>;
        case "CNAME": return resolver.resolveCname(name) as unknown as Promise<AnyDnsRecord[]>;
        case "MX": return resolver.resolveMx(name) as unknown as Promise<AnyDnsRecord[]>;
        case "TXT": return resolver.resolveTxt(name) as unknown as Promise<AnyDnsRecord[]>;
        case "NS": return resolver.resolveNs(name) as unknown as Promise<AnyDnsRecord[]>;
        case "SRV": return resolver.resolveSrv(name) as unknown as Promise<AnyDnsRecord[]>;
        case "CAA": return resolver.resolveCaa(name) as unknown as Promise<AnyDnsRecord[]>;
        case "PTR": return resolver.resolvePtr(name) as unknown as Promise<AnyDnsRecord[]>;
        case "SOA": return [await resolver.resolveSoa(name)] as unknown as Promise<AnyDnsRecord[]>;
        default:
          const any = await resolver.resolveAny(name);
          return any as unknown as AnyDnsRecord[];
      }
    })();

    const timeoutPromise = new Promise<never>((_, reject) =>
      setTimeout(() => reject(new Error("DNS_TIMEOUT")), this.timeoutMs)
    );

    const results = await Promise.race([promise, timeoutPromise]);
    return results.map((r: AnyDnsRecord) => ({
      type: typeof r === "object" && r !== null && "type" in r ? (r as DnsRecordBase).type : type,
      value: typeof r === "object" && r !== null && "value" in r ? (r as DnsRecordBase).value : String(r),
      ttl: typeof r === "object" && r !== null && "ttl" in r ? (r as DnsRecordBase).ttl : 0,
    }));
  }

  /** Mapeia código de erro Node para código DNS padrão */
  private mapErrorCode(error: Error | null): string {
    if (!error) return "UNKNOWN";
    const code = (error as any).code;
    switch (code) {
      case "ENOTFOUND": return "NXDOMAIN";
      case "ENODATA": return "NODATA";
      case "ECONNREFUSED": return "REFUSED";
      case "ETIMEDOUT": return "TIMEOUT";
      case "DNS_TIMEOUT": return "TIMEOUT";
      default: return "SERVFAIL";
    }
  }

  /** Constrói FQDN completo */
  private buildFqdn(record: CloudflareRecord): string {
    const name = record.name;
    const zone = record.zone_name;

    if (name === "@" || name === "") {
      return zone;
    }

    // Se o nome já termina com o zone_name, já é FQDN completo
    if (name.endsWith(`.${zone}`) || name === zone) {
      return name.replace(/\.+$/, ".");
    }

    return `${name}.${zone}`.replace(/\.+$/, ".");
  }
}