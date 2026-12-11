import type { CloudflareRecord, McpConfig } from "./types.js";

const CF_API_BASE = "https://api.cloudflare.com/client/v4";

/** Cliente Cloudflare usando fetch nativo (evita problemas de tipos do SDK) */
export class CloudflareClient {
  private config: McpConfig;
  private headers: Record<string, string>;

  constructor(config: McpConfig) {
    this.config = config;
    this.headers = {
      "Authorization": `Bearer ${config.cloudflareApiToken}`,
      "Content-Type": "application/json",
    };
  }

  private async request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
    const url = `${CF_API_BASE}${endpoint}`;
    const response = await fetch(url, {
      ...options,
      headers: { ...this.headers, ...options.headers },
    });

    if (!response.ok) {
      const error = await response.json().catch(() => ({}));
      throw new Error(`Cloudflare API error: ${response.status} ${response.statusText} - ${JSON.stringify(error)}`);
    }

    return response.json() as Promise<T>;
  }

  /** Lista todas as zonas acessíveis pelo token */
  async listZones(params?: { accountId?: string; perPage?: number }) {
    const zones: any[] = [];
    let page = 1;
    const perPage = params?.perPage ?? 50;

    while (true) {
      const queryParams = new URLSearchParams({
        page: page.toString(),
        per_page: perPage.toString(),
      });
      if (params?.accountId) queryParams.set("account.id", params.accountId);
      if (this.config.cloudflareAccountId && !params?.accountId) {
        queryParams.set("account.id", this.config.cloudflareAccountId);
      }

      const response = await this.request<{ result: any[]; result_info: any }>(`/zones?${queryParams}`);
      zones.push(...response.result);

      if (response.result_info.page >= response.result_info.total_pages) {
        break;
      }
      page++;
    }

    return zones;
  }

  /** Busca uma zona pelo nome ou ID */
  async getZone(identifier: string) {
    // Tenta por ID primeiro (32 chars hex)
    if (identifier.match(/^[a-f0-9]{32}$/)) {
      try {
        const response = await this.request<{ result: any }>(`/zones/${identifier}`);
        return response.result;
      } catch {
        // Não encontrado por ID, tenta por nome
      }
    }

    // Busca por nome
    const response = await this.request<{ result: any[] }>(`/zones?name=${encodeURIComponent(identifier)}`);
    if (response.result.length === 0) {
      throw new Error(`Zona não encontrada: ${identifier}`);
    }
    if (response.result.length > 1) {
      throw new Error(`Múltiplas zonas encontradas para: ${identifier}`);
    }
    return response.result[0];
  }

  /** Lista TODOS os registros DNS de uma zona (com paginação) */
  async listAllRecords(zoneId: string): Promise<CloudflareRecord[]> {
    // Busca nome da zona para preencher zone_name nos registros
    const zoneResponse = await this.request<{ result: any }>(`/zones/${zoneId}`);
    const zoneName = zoneResponse.result?.name ?? "";

    const records: CloudflareRecord[] = [];
    let page = 1;
    const perPage = 100;

    while (true) {
      const response = await this.request<{ result: any[]; result_info: any }>(
        `/zones/${zoneId}/dns_records?page=${page}&per_page=${perPage}`
      );

      records.push(...response.result.map(r => this.mapRecord(r, zoneName)));

      if (response.result_info.page >= response.result_info.total_pages) {
        break;
      }
      page++;
    }

    return records;
  }

  /** Busca um registro específico */
  async getRecord(zoneId: string, recordId: string): Promise<CloudflareRecord> {
    const response = await this.request<{ result: any }>(`/zones/${zoneId}/dns_records/${recordId}`);
    // Busca nome da zona
    const zoneResponse = await this.request<{ result: any }>(`/zones/${zoneId}`);
    const zoneName = zoneResponse.result?.name ?? "";
    return this.mapRecord(response.result, zoneName);
  }

  /** Mapeia resposta da API para nosso tipo */
  private mapRecord(record: any, zoneName?: string): CloudflareRecord {
    return {
      id: record.id,
      zone_id: record.zone_id,
      zone_name: zoneName ?? record.zone_name ?? "",
      name: record.name,
      type: record.type,
      content: record.content,
      ttl: record.ttl,
      priority: record.priority ?? null,
      proxied: record.proxied,
      comment: record.comment,
      tags: record.tags,
      meta: record.meta,
      created_on: record.created_on,
      modified_on: record.modified_on,
    };
  }

  /** Verifica se o token tem permissão necessária */
  async validateToken(): Promise<{ valid: boolean; permissions: string[]; error?: string }> {
    try {
      const response = await this.request<{ result: any }>("/user/tokens/verify");
      return {
        valid: true,
        permissions: response.result?.permissions ?? [],
      };
    } catch (error: any) {
      return {
        valid: false,
        permissions: [],
        error: error.message,
      };
    }
  }
}

/** Cria cliente a partir de variáveis de ambiente */
export function createClientFromEnv(): CloudflareClient {
  const token = process.env.CLOUDFLARE_API_TOKEN;
  if (!token) {
    throw new Error("CLOUDFLARE_API_TOKEN não configurado. Crie um token em https://dash.cloudflare.com/profile/api-tokens com permissão Zone:DNS:Read");
  }

  return new CloudflareClient({
    cloudflareApiToken: token,
    cloudflareAccountId: process.env.CLOUDFLARE_ACCOUNT_ID,
    defaultResolvers: (process.env.DNS_RESOLVERS ?? "1.1.1.1,8.8.8.8,9.9.9.9").split(","),
    timeoutMs: parseInt(process.env.DNS_TIMEOUT_MS ?? "5000"),
    maxConcurrent: parseInt(process.env.MAX_CONCURRENT ?? "10"),
    httpCheckEnabled: process.env.HTTP_CHECK_ENABLED === "true",
    httpCheckTimeoutMs: parseInt(process.env.HTTP_CHECK_TIMEOUT_MS ?? "3000"),
  });
}