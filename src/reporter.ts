import type { AuditResult, AuditRecordResult, AuditSummary, RecordClassification } from "./types";

/** Cores por severidade/classificação */
const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: "🔴",
  HIGH: "🟠",
  MEDIUM: "🟡",
  LOW: "🔵",
  INFO: "🟢",
};

const CLASSIFICATION_ICONS: Record<RecordClassification, string> = {
  VALID: "✅",
  NXDOMAIN: "❌",
  SERVFAIL: "💥",
  REFUSED: "🚫",
  TIMEOUT: "⏱",
  CNAME_LOOP: "🔄",
  CNAME_DANGLING: "💔",
  ORPHANED: "🗑",
  PARKING: "🅿️",
  STALE: "💤",
  MISMATCH: "⚠️",
  WARNING: "⚠️",
};

/** Gera relatório Markdown completo */
export function generateMarkdownReport(result: AuditResult): string {
  const { summary, records, metadata } = result;
  const lines: string[] = [];

  // Header
  lines.push(`# 📋 Auditoria DNS Cloudflare: ${summary.zoneName}`);
  lines.push("");
  lines.push(`**Zone ID:** \`${summary.zoneId}\``);
  lines.push(`**Data:** ${new Date(summary.scannedAt).toLocaleString("pt-BR")}`);
  lines.push(`**Duração:** ${(summary.scanDurationMs / 1000).toFixed(1)}s`);
  lines.push(`**Registros totais:** ${summary.totalRecords}`);
  lines.push(`**Versão da ferramenta:** ${metadata.toolVersion}`);
  lines.push("");

  // Resumo executivo
  lines.push("## 📊 Resumo Executivo");
  lines.push("");
  lines.push("| Classificação | Quantidade | Severidade |");
  lines.push("|---------------|------------|------------|");

  const classOrder: RecordClassification[] = [
    "VALID", "NXDOMAIN", "CNAME_DANGLING", "CNAME_LOOP",
    "SERVFAIL", "REFUSED", "TIMEOUT", "MISMATCH",
    "PARKING", "ORPHANED", "STALE", "WARNING",
  ];

  for (const cls of classOrder) {
    const count = summary.byClassification[cls] ?? 0;
    if (count > 0) {
      const icon = CLASSIFICATION_ICONS[cls];
      let severity = "INFO";
      if (["NXDOMAIN", "SERVFAIL", "CNAME_LOOP", "CNAME_DANGLING"].includes(cls)) severity = "CRITICAL";
      else if (["REFUSED", "TIMEOUT", "MISMATCH"].includes(cls)) severity = "HIGH";
      else if (["PARKING", "ORPHANED", "STALE"].includes(cls)) severity = "MEDIUM";
      else if (cls === "WARNING") severity = "LOW";
      const sevIcon = SEVERITY_COLORS[severity];
      lines.push(`| ${icon} ${cls} | ${count} | ${sevIcon} ${severity} |`);
    }
  }

  lines.push("");
  lines.push(`**🔴 Críticos:** ${summary.bySeverity.CRITICAL} | **🟠 Altos:** ${summary.bySeverity.HIGH} | **🟡 Médios:** ${summary.bySeverity.MEDIUM} | **🔵 Baixos:** ${summary.bySeverity.LOW} | **🟢 OK:** ${summary.bySeverity.INFO}`);
  lines.push("");

  // Detalhes por severidade
  if (summary.criticalIssues > 0) {
    lines.push("## 🚨 Issues Críticos/Alta Prioridade");
    lines.push("");
    const criticalRecords = records.filter(r => r.severity === "CRITICAL" || r.severity === "HIGH");
    for (const r of criticalRecords) {
      lines.push(`### ${CLASSIFICATION_ICONS[r.classification]} ${r.record.name === "@" ? r.record.zone_name : `${r.record.name}.${r.record.zone_name}`} (\`${r.record.type}\`)`);
      lines.push("");
      lines.push(`**Valor no Cloudflare:** \`${r.record.content}\``);
      lines.push(`**Status:** ${r.resolution.resolved ? "Resolve" : "Não resolve"} (${r.resolution.errorCode ?? "OK"})`);
      lines.push(`**Proxy:** ${r.record.proxied ? "🟠 Ativo" : "🔓 DNS Only"}`);
      lines.push(`**TTL:** ${r.record.ttl}s`);
      if (r.record.comment) lines.push(`**Comentário:** ${r.record.comment}`);
      lines.push("");
      lines.push(`**Detalhes:** ${r.details}`);
      lines.push("");
      lines.push("**🔧 Ações recomendadas:**");
      for (const rec of r.recommendations) {
        lines.push(`- ${rec}`);
      }
      lines.push("");
      lines.push("---");
      lines.push("");
    }
  }

  // Avisos
  const warnings = records.filter(r => r.severity === "MEDIUM" || r.severity === "LOW");
  if (warnings.length > 0) {
    lines.push("## ⚠️ Avisos e Recomendações");
    lines.push("");
    for (const r of warnings) {
      lines.push(`### ${CLASSIFICATION_ICONS[r.classification]} ${r.record.name === "@" ? r.record.zone_name : `${r.record.name}.${r.record.zone_name}`} (\`${r.record.type}\`)`);
      lines.push("");
      lines.push(`**Valor:** \`${r.record.content}\``);
      lines.push(`**Detalhes:** ${r.details}`);
      if (r.recommendations.length > 0) {
        lines.push("**Recomendações:**");
        for (const rec of r.recommendations) {
          lines.push(`- ${rec}`);
        }
      }
      lines.push("");
    }
  }

  // Registros válidos (resumo)
  const validRecords = records.filter(r => r.classification === "VALID");
  if (validRecords.length > 0) {
    lines.push("## ✅ Registros Válidos");
    lines.push("");
    lines.push("| Registro | Tipo | Valor | Proxy | TTL |");
    lines.push("|----------|------|-------|-------|-----|");
    for (const r of validRecords) {
      const name = r.record.name === "@" ? r.record.zone_name : `${r.record.name}.${r.record.zone_name}`;
      lines.push(`| ${name} | ${r.record.type} | \`${r.record.content}\` | ${r.record.proxied ? "🟠" : "🔓"} | ${r.record.ttl}s |`);
    }
    lines.push("");
  }

  // Metadados técnicos
  lines.push("## 🔧 Metadados Técnicos");
  lines.push("");
  lines.push(`- **Resolvers DNS usados:** ${metadata.dnsResolversUsed.join(", ")}`);
  lines.push(`- **Verificação HTTP:** ${metadata.options.checkHttp ? "Sim" : "Não"}`);
  lines.push(`- **Seguir CNAME:** ${metadata.options.followCname ? "Sim" : "Não"}`);
  lines.push(`- **Comparar DNS público:** ${metadata.options.checkPublicDns ? "Sim" : "Não"}`);
  lines.push(`- **Cloudflare API:** ${metadata.cloudflareApiVersion ?? "v4"}`);
  lines.push("");

  lines.push("---");
  lines.push(`*Relatório gerado por [cloudflare-dns-audit](${metadata.toolVersion}) em ${new Date().toISOString()}*`);

  return lines.join("\n");
}

/** Gera relatório HTML bonito */
export function generateHtmlReport(result: AuditResult): string {
  const { summary, records, metadata } = result;
  const criticalRecords = records.filter(r => r.severity === "CRITICAL" || r.severity === "HIGH");
  const warningRecords = records.filter(r => r.severity === "MEDIUM" || r.severity === "LOW");
  const validRecords = records.filter(r => r.classification === "VALID");

  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Auditoria DNS Cloudflare - ${summary.zoneName}</title>
  <style>
    ${getHtmlStyles()}
  </style>
</head>
<body>
  <div class="container">
    <header class="header">
      <h1>📋 Auditoria DNS Cloudflare</h1>
      <h2>${summary.zoneName}</h2>
      <div class="meta">
        <span>Zone ID: <code>${summary.zoneId}</code></span>
        <span>📅 ${new Date(summary.scannedAt).toLocaleString("pt-BR")}</span>
        <span>⏱ ${(summary.scanDurationMs / 1000).toFixed(1)}s</span>
        <span>📊 ${summary.totalRecords} registros</span>
      </div>
    </header>

    <section class="summary">
      <h2>📊 Resumo Executivo</h2>
      <div class="stats-grid">
        <div class="stat critical"><span class="count">${summary.bySeverity.CRITICAL}</span><span class="label">Críticos</span></div>
        <div class="stat high"><span class="count">${summary.bySeverity.HIGH}</span><span class="label">Altos</span></div>
        <div class="stat medium"><span class="count">${summary.bySeverity.MEDIUM}</span><span class="label">Médios</span></div>
        <div class="stat low"><span class="count">${summary.bySeverity.LOW}</span><span class="label">Baixos</span></div>
        <div class="stat info"><span class="count">${summary.bySeverity.INFO}</span><span class="label">OK</span></div>
      </div>
      <table class="summary-table">
        <thead>
          <tr><th>Classificação</th><th>Qtd</th><th>Severidade</th></tr>
        </thead>
        <tbody>
          ${Object.entries(summary.byClassification)
            .filter(([, v]) => v > 0)
            .map(([cls, count]) => `
            <tr class="${cls.toLowerCase()}">
              <td><span class="icon">${CLASSIFICATION_ICONS[cls as RecordClassification]}</span> ${cls}</td>
              <td>${count}</td>
              <td><span class="severity ${getSeverityClass(cls)}">${getSeverityLabel(cls)}</span></td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </section>

    ${criticalRecords.length > 0 ? `
    <section class="issues critical">
      <h2>🚨 Issues Críticos/Alta Prioridade</h2>
      ${criticalRecords.map(r => renderRecordCard(r, true)).join("")}
    </section>
    ` : ""}

    ${warningRecords.length > 0 ? `
    <section class="issues warnings">
      <h2>⚠️ Avisos e Recomendações</h2>
      ${warningRecords.map(r => renderRecordCard(r, false)).join("")}
    </section>
    ` : ""}

    ${validRecords.length > 0 ? `
    <section class="valid">
      <h2>✅ Registros Válidos (${validRecords.length})</h2>
      <table class="records-table">
        <thead>
          <tr><th>Registro</th><th>Tipo</th><th>Valor</th><th>Proxy</th><th>TTL</th></tr>
        </thead>
        <tbody>
          ${validRecords.map(r => `
            <tr>
              <td><code>${r.record.name === "@" ? r.record.zone_name : `${r.record.name}.${r.record.zone_name}`}</code></td>
              <td><span class="type-badge">${r.record.type}</span></td>
              <td><code>${r.record.content}</code></td>
              <td>${r.record.proxied ? '<span class="proxy proxied">🟠 Proxied</span>' : '<span class="proxy dns-only">🔓 DNS Only</span>'}</td>
              <td>${r.record.ttl}s</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </section>
    ` : ""}

    <footer class="footer">
      <p>Gerado por <strong>cloudflare-dns-audit</strong> v${metadata.toolVersion}</p>
      <p>${new Date().toISOString()}</p>
    </footer>
  </div>
</body>
</html>`;
}

function getSeverityClass(cls: string): string {
  if (["NXDOMAIN", "SERVFAIL", "CNAME_LOOP", "CNAME_DANGLING"].includes(cls)) return "critical";
  if (["REFUSED", "TIMEOUT", "MISMATCH"].includes(cls)) return "high";
  if (["PARKING", "ORPHANED", "STALE"].includes(cls)) return "medium";
  if (cls === "WARNING") return "low";
  return "info";
}

function getSeverityLabel(cls: string): string {
  if (["NXDOMAIN", "SERVFAIL", "CNAME_LOOP", "CNAME_DANGLING"].includes(cls)) return "🔴 CRITICAL";
  if (["REFUSED", "TIMEOUT", "MISMATCH"].includes(cls)) return "🟠 HIGH";
  if (["PARKING", "ORPHANED", "STALE"].includes(cls)) return "🟡 MEDIUM";
  if (cls === "WARNING") return "🔵 LOW";
  return "🟢 INFO";
}

function renderRecordCard(r: AuditRecordResult, isCritical: boolean): string {
  const name = r.record.name === "@" ? r.record.zone_name : `${r.record.name}.${r.record.zone_name}`;
  const icon = CLASSIFICATION_ICONS[r.classification];
  const severityClass = r.severity.toLowerCase();

  return `
  <article class="record-card ${severityClass}">
    <header>
      <h3>${icon} <code>${name}</code> <span class="type-badge">${r.record.type}</span></h3>
      <div class="record-meta">
        <span class="value">Valor: <code>${r.record.content}</code></span>
        <span class="proxy ${r.record.proxied ? "proxied" : "dns-only"}">${r.record.proxied ? "🟠 Proxied" : "🔓 DNS Only"}</span>
        <span class="ttl">TTL: ${r.record.ttl}s</span>
        ${r.record.comment ? `<span class="comment">💬 ${r.record.comment}</span>` : ""}
      </div>
    </header>
    <div class="details">
      <p><strong>Status:</strong> ${r.resolution.resolved ? "✅ Resolve" : "❌ Não resolve"} (${r.resolution.errorCode ?? "OK"})</p>
      <p><strong>Detalhes:</strong> ${r.details}</p>
      ${r.resolution.cnameChain ? `<p><strong>Cadeia CNAME:</strong> <code>${r.resolution.cnameChain.join(" → ")}</code></p>` : ""}
    </div>
    ${r.recommendations.length > 0 ? `
    <div class="recommendations">
      <strong>🔧 Ações recomendadas:</strong>
      <ul>
        ${r.recommendations.map(rec => `<li>${rec}</li>`).join("")}
      </ul>
    </div>
    ` : ""}
  </article>
  `;
}

function getHtmlStyles(): string {
  return `
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #1a1a2e; background: #f8f9fa; }
    .container { max-width: 1000px; margin: 0 auto; padding: 2rem; }
    .header { text-align: center; margin-bottom: 2rem; padding: 2rem; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; border-radius: 16px; box-shadow: 0 4px 20px rgba(102, 126, 234, 0.3); }
    .header h1 { font-size: 2rem; margin-bottom: 0.5rem; }
    .header h2 { font-size: 1.5rem; font-weight: 400; opacity: 0.9; }
    .meta { display: flex; justify-content: center; gap: 1.5rem; margin-top: 1rem; flex-wrap: wrap; font-size: 0.9rem; }
    .meta code { background: rgba(255,255,255,0.2); padding: 0.2rem 0.5rem; border-radius: 4px; }
    section { background: white; border-radius: 12px; padding: 1.5rem; margin-bottom: 1.5rem; box-shadow: 0 2px 8px rgba(0,0,0,0.05); }
    h2 { color: #2d3748; margin-bottom: 1rem; padding-bottom: 0.5rem; border-bottom: 2px solid #e2e8f0; }
    .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(100px, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }
    .stat { text-align: center; padding: 1rem; border-radius: 8px; }
    .stat .count { display: block; font-size: 2rem; font-weight: 700; }
    .stat .label { font-size: 0.85rem; opacity: 0.8; }
    .stat.critical { background: #fff5f5; color: #c53030; }
    .stat.high { background: #fffaf0; color: #dd6b20; }
    .stat.medium { background: #fffff0; color: #d69e2e; }
    .stat.low { background: #ebf8ff; color: #3182ce; }
    .stat.info { background: #f0fff4; color: #38a169; }
    .summary-table { width: 100%; border-collapse: collapse; }
    .summary-table th, .summary-table td { padding: 0.75rem; text-align: left; border-bottom: 1px solid #e2e8f0; }
    .summary-table th { background: #f7fafc; font-weight: 600; }
    .summary-table .icon { margin-right: 0.5rem; }
    .severity { padding: 0.25rem 0.5rem; border-radius: 4px; font-size: 0.8rem; font-weight: 600; }
    .severity.critical { background: #fed7d7; color: #c53030; }
    .severity.high { background: #feebc8; color: #dd6b20; }
    .severity.medium { background: #faf089; color: #d69e2e; }
    .severity.low { background: #bee3f8; color: #3182ce; }
    .severity.info { background: #c6f6d5; color: #38a169; }
    .record-card { border: 1px solid #e2e8f0; border-radius: 8px; padding: 1rem; margin-bottom: 1rem; transition: box-shadow 0.2s; }
    .record-card:hover { box-shadow: 0 4px 12px rgba(0,0,0,0.1); }
    .record-card.critical { border-left: 4px solid #e53e3e; }
    .record-card.high { border-left: 4px solid #dd6b20; }
    .record-card.medium { border-left: 4px solid #d69e2e; }
    .record-card.low { border-left: 4px solid #4299e1; }
    .record-card header { display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 0.75rem; flex-wrap: wrap; gap: 0.5rem; }
    .record-card h3 { font-size: 1.1rem; }
    .type-badge { background: #edf2f7; color: #4a5568; padding: 0.15rem 0.5rem; border-radius: 4px; font-size: 0.75rem; font-weight: 600; }
    .record-meta { display: flex; gap: 1rem; flex-wrap: wrap; font-size: 0.85rem; color: #718096; }
    .record-meta code { background: #edf2f7; padding: 0.15rem 0.4rem; border-radius: 4px; }
    .record-meta .proxy.proxied { color: #dd6b20; font-weight: 500; }
    .record-meta .proxy.dns-only { color: #38a169; font-weight: 500; }
    .details p { margin: 0.5rem 0; }
    .details code { background: #edf2f7; padding: 0.15rem 0.4rem; border-radius: 4px; font-size: 0.85rem; }
    .recommendations { margin-top: 1rem; padding-top: 1rem; border-top: 1px solid #e2e8f0; }
    .recommendations ul { margin: 0.5rem 0 0 1.5rem; }
    .recommendations li { margin: 0.25rem 0; }
    .records-table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
    .records-table th, .records-table td { padding: 0.75rem; text-align: left; border-bottom: 1px solid #e2e8f0; }
    .records-table th { background: #f7fafc; font-weight: 600; }
    .records-table code { background: #edf2f7; padding: 0.2rem 0.4rem; border-radius: 4px; }
    .footer { text-align: center; color: #a0aec0; font-size: 0.85rem; padding: 2rem; }
    @media (max-width: 640px) {
      .container { padding: 1rem; }
      .meta { flex-direction: column; gap: 0.5rem; }
      .record-meta { flex-direction: column; gap: 0.25rem; }
    }
  `;
}

/** Gera CSV para planilhas */
export function generateCsvReport(result: AuditResult): string {
  const headers = [
    "Registro", "Tipo", "Valor Cloudflare", "Proxy", "TTL", "Classificação",
    "Severidade", "Resolve Público", "Erro", "Código Erro", "Tempo Resposta (ms)",
    "Cadeia CNAME", "Detalhes", "Recomendações", "Match Público"
  ];

  const rows = result.records.map(r => [
    r.record.name === "@" ? r.record.zone_name : `${r.record.name}.${r.record.zone_name}`,
    r.record.type,
    r.record.content,
    r.record.proxied ? "Proxied" : "DNS Only",
    r.record.ttl,
    r.classification,
    r.severity,
    r.resolution.resolved ? "Sim" : "Não",
    r.resolution.error ?? "",
    r.resolution.errorCode ?? "",
    r.resolution.responseTimeMs,
    r.resolution.cnameChain?.join(" → ") ?? "",
    r.details.replace(/"/g, '""'),
    r.recommendations.join(" | ").replace(/"/g, '""'),
    r.publicResolutionMatch ? "Sim" : "Não",
  ]);

  return [headers.join(","), ...rows.map(row => row.map(c => `"${c}"`).join(","))].join("\n");
}