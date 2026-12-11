import { describe, it, expect, vi, beforeEach } from "vitest";
import { DnsAnalyzer } from "../src/analyzer.js";
import type { CloudflareRecord, DnsResolutionResult } from "../src/types.js";

const createMockRecord = (overrides: Partial<CloudflareRecord> = {}): CloudflareRecord => ({
  id: "rec_123",
  zone_id: "zone_123",
  zone_name: "exemplo.com",
  name: "www",
  type: "A",
  content: "1.2.3.4", // IP definitivamente não parking
  ttl: 3600,
  priority: null,
  proxied: false,
  comment: null,
  tags: [],
  meta: {},
  created_on: "2024-01-01T00:00:00Z",
  modified_on: "2024-01-01T00:00:00Z",
  ...overrides,
});

const createMockResolution = (overrides: Partial<DnsResolutionResult> = {}): DnsResolutionResult => {
  const record = createMockRecord();
  return {
    record,
    resolved: true,
    answers: [{ type: "A", value: record.content, ttl: 3600 }],
    error: null,
    errorCode: null,
    responseTimeMs: 50,
    authoritative: false,
    ...overrides,
  };
};

describe("DnsAnalyzer", () => {
  let analyzer: DnsAnalyzer;

  beforeEach(() => {
    analyzer = new DnsAnalyzer(false);
  });

  describe("classify - VALID", () => {
    it("should classify matching A record as VALID", () => {
      const record = createMockRecord({ type: "A", content: "1.2.3.4" });
      const resolution = createMockResolution({
        resolved: true,
        answers: [{ type: "A", value: "1.2.3.4", ttl: 3600 }],
      });

      const result = analyzer.analyze(record, resolution);

      expect(result.classification).toBe("VALID");
      expect(result.severity).toBe("INFO");
    });

    it("should classify matching CNAME with A resolution as VALID", () => {
      const record = createMockRecord({
        name: "www",
        type: "CNAME",
        content: "target.example.com",
      });
      const resolution = createMockResolution({
        resolved: true,
        answers: [{ type: "A", value: "1.2.3.4", ttl: 3600 }],
        cnameChain: ["www.exemplo.com", "target.example.com"],
      });

      const result = analyzer.analyze(record, resolution);

      expect(result.classification).toBe("VALID");
    });
  });

  describe("classify - NXDOMAIN", () => {
    it("should classify NXDOMAIN as CRITICAL", () => {
      const record = createMockRecord({ type: "A", content: "1.2.3.4" });
      const resolution = createMockResolution({
        resolved: false,
        error: "ENOTFOUND",
        errorCode: "NXDOMAIN",
        answers: undefined,
      });

      const result = analyzer.analyze(record, resolution);

      expect(result.classification).toBe("NXDOMAIN");
      expect(result.severity).toBe("CRITICAL");
    });
  });

  describe("classify - CNAME_DANGLING", () => {
    it("should classify dangling CNAME as CRITICAL", () => {
      const record = createMockRecord({
        type: "CNAME",
        content: "nonexistent.example.com",
      });
      const resolution = createMockResolution({
        resolved: false,
        error: "CNAME target not found",
        errorCode: "CNAME_DANGLING",
        answers: undefined,
        cnameChain: ["www.exemplo.com", "nonexistent.example.com"],
      });

      const result = analyzer.analyze(record, resolution);

      expect(result.classification).toBe("CNAME_DANGLING");
      expect(result.severity).toBe("CRITICAL");
    });
  });

  describe("classify - PARKING", () => {
    it("should detect parking by name pattern", () => {
      const record = createMockRecord({
        name: "parking",
        type: "A",
        content: "1.2.3.4",
      });
      const resolution = createMockResolution({
        resolved: true,
        answers: [{ type: "A", value: "1.2.3.4", ttl: 3600 }],
      });

      const result = analyzer.analyze(record, resolution);

      expect(result.classification).toBe("PARKING");
      expect(result.severity).toBe("MEDIUM");
    });

    it("should detect parking by IP", () => {
      const record = createMockRecord({
        type: "A",
        content: "104.16.0.1", // Cloudflare parking IP
      });
      const resolution = createMockResolution({
        resolved: true,
        answers: [{ type: "A", value: "104.16.0.1", ttl: 3600 }],
      });

      const result = analyzer.analyze(record, resolution);

      expect(result.classification).toBe("PARKING");
    });

    it("should detect parking by CNAME target", () => {
      const record = createMockRecord({
        type: "CNAME",
        content: "parking.provider.com",
      });
      const resolution = createMockResolution({
        resolved: true,
        answers: [{ type: "CNAME", value: "parking.provider.com", ttl: 3600 }],
      });

      const result = analyzer.analyze(record, resolution);

      expect(result.classification).toBe("PARKING");
    });
  });

  describe("classify - ORPHANED", () => {
    it("should detect _acme-challenge as orphaned", () => {
      const record = createMockRecord({
        name: "_acme-challenge",
        type: "TXT",
        content: "old-challenge-token",
      });
      const resolution = createMockResolution({
        resolved: true,
        answers: [{ type: "TXT", value: "old-challenge-token", ttl: 3600 }],
      });

      const result = analyzer.analyze(record, resolution);

      expect(result.classification).toBe("ORPHANED");
      expect(result.severity).toBe("MEDIUM");
    });

    it("should detect wildcard as orphaned", () => {
      const record = createMockRecord({
        name: "*",
        type: "A",
        content: "1.2.3.4",
      });
      const resolution = createMockResolution({
        resolved: true,
        answers: [{ type: "A", value: "1.2.3.4", ttl: 3600 }],
      });

      const result = analyzer.analyze(record, resolution);

      expect(result.classification).toBe("ORPHANED");
    });

    it("should detect autoconfig as orphaned", () => {
      const record = createMockRecord({
        name: "autoconfig",
        type: "A",
        content: "1.2.3.4",
      });
      const resolution = createMockResolution({
        resolved: true,
        answers: [{ type: "A", value: "1.2.3.4", ttl: 3600 }],
      });

      const result = analyzer.analyze(record, resolution);

      expect(result.classification).toBe("ORPHANED");
    });
  });

  describe("classify - WARNING", () => {
    it("should warn on low TTL", () => {
      const record = createMockRecord({
        type: "A",
        content: "1.2.3.4",
        ttl: 60, // Muito baixo
      });
      const resolution = createMockResolution({
        resolved: true,
        answers: [{ type: "A", value: "1.2.3.4", ttl: 60 }],
      });

      const result = analyzer.analyze(record, resolution);

      expect(result.classification).toBe("WARNING");
      expect(result.severity).toBe("LOW");
      expect(result.details).toContain("TTL muito baixo");
    });

    it("should warn on proxied TXT record", () => {
      const record = createMockRecord({
        type: "TXT",
        content: "v=spf1 ...",
        proxied: true, // Desnecessário
      });
      const resolution = createMockResolution({
        resolved: true,
        answers: [{ type: "TXT", value: "v=spf1 ...", ttl: 3600 }],
      });

      const result = analyzer.analyze(record, resolution);

      expect(result.classification).toBe("WARNING");
      expect(result.recommendations.some(r => r.includes("proxy"))).toBe(true);
    });

    it("should warn on CNAME at root", () => {
      const record = createMockRecord({
        name: "@",
        type: "CNAME",
        content: "target.example.com",
      });
      const resolution = createMockResolution({
        resolved: true,
        answers: [{ type: "A", value: "1.2.3.4", ttl: 3600 }],
      });

      const result = analyzer.analyze(record, resolution);

      expect(result.classification).toBe("WARNING");
      expect(result.details).toContain("CNAME na raiz");
    });

    it("should warn on SPF in TXT", () => {
      const record = createMockRecord({
        type: "TXT",
        content: "v=spf1 include:_spf.google.com ~all",
      });
      const resolution = createMockResolution({
        resolved: true,
        answers: [{ type: "TXT", value: "v=spf1 include:_spf.google.com ~all", ttl: 3600 }],
      });

      const result = analyzer.analyze(record, resolution);

      expect(result.classification).toBe("WARNING");
      expect(result.details).toContain("SPF em TXT");
    });

    it("should warn on DMARC p=none", () => {
      const record = createMockRecord({
        name: "_dmarc",
        type: "TXT",
        content: "v=DMARC1; p=none;",
      });
      const resolution = createMockResolution({
        resolved: true,
        answers: [{ type: "TXT", value: "v=DMARC1; p=none;", ttl: 3600 }],
      });

      const result = analyzer.analyze(record, resolution);

      expect(result.classification).toBe("WARNING");
      expect(result.details).toContain("DMARC policy=none");
    });
  });

  describe("classify - MISMATCH", () => {
    it("should detect mismatch between Cloudflare and public DNS", () => {
      const record = createMockRecord({
        type: "A",
        content: "1.2.3.4", // Cloudflare diz 192.0.2.1
        proxied: false,
      });
      const resolution = createMockResolution({
        resolved: true,
        answers: [{ type: "A", value: "192.0.2.99", ttl: 3600 }], // Público resolve 192.0.2.99
      });

      const result = analyzer.analyze(record, resolution);

      expect(result.classification).toBe("MISMATCH");
      expect(result.severity).toBe("HIGH");
      expect(result.publicResolutionMatch).toBe(false);
    });

    it("should NOT mismatch when proxied (Cloudflare shows proxy IP)", () => {
      const record = createMockRecord({
        type: "A",
        content: "104.16.0.1", // IP do proxy Cloudflare
        proxied: true,
      });
      const resolution = createMockResolution({
        resolved: true,
        answers: [{ type: "A", value: "1.2.3.4", ttl: 3600 }], // Público resolve IP real
      });

      const result = analyzer.analyze(record, resolution);

      // Proxied records não comparam conteúdo
      expect(result.publicResolutionMatch).toBe(true);
    });
  });

  describe("generateRecommendations", () => {
    it("should recommend removal for NXDOMAIN", () => {
      const record = createMockRecord({ type: "A", content: "1.2.3.4" });
      const resolution = createMockResolution({
        resolved: false,
        errorCode: "NXDOMAIN",
      });

      const result = analyzer.analyze(record, resolution);

      expect(result.recommendations).toContain("Remova o registro - o destino não existe mais");
    });

    it("should recommend fixing CNAME loop", () => {
      const record = createMockRecord({ type: "CNAME", content: "loop.example.com" });
      const resolution = createMockResolution({
        resolved: false,
        errorCode: "CNAME_LOOP",
        cnameChain: ["a.example.com", "b.example.com", "a.example.com"],
      });

      const result = analyzer.analyze(record, resolution);

      expect(result.recommendations.some(r => r.includes("loop"))).toBe(true);
    });

    it("should recommend comment for problematic records", () => {
      const record = createMockRecord({ type: "A", content: "1.2.3.4", comment: null });
      const resolution = createMockResolution({
        resolved: false,
        errorCode: "NXDOMAIN",
      });

      const result = analyzer.analyze(record, resolution);

      expect(result.recommendations.some(r => r.includes("comentário"))).toBe(true);
    });
  });

  describe("generateSummary", () => {
    it("should count classifications correctly", () => {
      const records = [
        analyzer.analyze(createMockRecord({ name: "a" }), createMockResolution({})),
        analyzer.analyze(createMockRecord({ name: "b" }), createMockResolution({
          resolved: false, errorCode: "NXDOMAIN"
        })),
        analyzer.analyze(createMockRecord({ name: "c" }), createMockResolution({
          resolved: false, errorCode: "CNAME_DANGLING"
        })),
      ];

      const summary = analyzer.generateSummary("zone_123", "test.com", records, 1000);

      expect(summary.totalRecords).toBe(3);
      expect(summary.byClassification.VALID).toBe(1);
      expect(summary.byClassification.NXDOMAIN).toBe(1);
      expect(summary.byClassification.CNAME_DANGLING).toBe(1);
      expect(summary.criticalIssues).toBe(2); // NXDOMAIN + CNAME_DANGLING
      expect(summary.validRecords).toBe(1);
    });
  });
});