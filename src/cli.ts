#!/usr/bin/env node
import { Command } from "commander";
import chalk from "chalk";
import ora from "ora";
import { createClientFromEnv } from "./cloudflare-client.js";
import { PublicDnsResolver } from "./dns-resolver.js";
import { DnsAnalyzer } from "./analyzer.js";
import { generateMarkdownReport, generateHtmlReport, generateCsvReport } from "./reporter.js";
import type { McpConfig, AuditResult } from "./types.js";
import fs from "node:fs/promises";
import path from "node:path";

const program = new Command();
const VERSION = "1.0.0";

let config: McpConfig;
let cfClient: ReturnType<typeof createClientFromEnv>;
let dnsResolver: PublicDnsResolver;
let analyzer: DnsAnalyzer;

async function init() {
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
    console.error(chalk.red("❌ CLOUDFLARE_API_TOKEN não configurado"));
    console.error(chalk.gray("   Crie em: https://dash.cloudflare.com/profile/api-tokens"));
    console.error(chalk.gray("   Permissões: Zone:DNS:Read, Zone:Zone:Read"));
    process.exit(1);
  }

  cfClient = createClientFromEnv();
  dnsResolver = new PublicDnsResolver(config.defaultResolvers, config.timeoutMs);
  analyzer = new DnsAnalyzer(config.httpCheckEnabled, config.httpCheckTimeoutMs);

  const validation = await cfClient.validateToken();
  if (!validation.valid) {
    console.error(chalk.red("❌ Token inválido:"), validation.error);
    process.exit(1);
  }
}

async function auditZone(zoneId: string, zoneName?: string, options: any = {}) {
  const startTime = Date.now();
  const spinner = ora(`Buscando zona ${zoneName ?? zoneId}...`).start();

  let zone = zoneName ? { id: zoneId, name: zoneName } : await cfClient.getZone(zoneId);
  spinner.succeed(`Zona: ${zone.name}`);

  spinner.text = "Listando registros DNS...";
  const records = await cfClient.listAllRecords(zone.id);
  spinner.succeed(`${records.length} registros encontrados`);

  // Filtros
  let filtered = records;
  if (options.onlyTypes?.length) {
    filtered = filtered.filter(r => options.onlyTypes.includes(r.type));
  }
  if (options.includeProxied === false) {
    filtered = filtered.filter(r => !r.proxied);
  }

  console.log(chalk.cyan(`\n🔍 Auditando ${filtered.length} registros...\n`));

  // Resolve com progresso
  const results = [];
  const concurrency = config.maxConcurrent;

  for (let i = 0; i < filtered.length; i += concurrency) {
    const batch = filtered.slice(i, i + concurrency);
    const batchSpinner = ora(`Lote ${Math.floor(i/concurrency)+1}/${Math.ceil(filtered.length/concurrency)}`).start();

    const batchResults = await Promise.all(
      batch.map(async (record) => {
        const resolution = await dnsResolver.resolve(record, options.followCname ?? true);
        return analyzer.analyze(record, resolution);
      })
    );

    results.push(...batchResults);
    batchSpinner.succeed(`Lote ${Math.floor(i/concurrency)+1} concluído`);
  }

  const summary = analyzer.generateSummary(zone.id, zone.name, results, Date.now() - startTime);

  return { summary, records: results, metadata: {
    toolVersion: VERSION,
    cloudflareApiVersion: "v4",
    dnsResolversUsed: config.defaultResolvers,
    options: { checkHttp: config.httpCheckEnabled, followCname: options.followCname ?? true, checkPublicDns: options.checkPublicDns ?? true, customResolvers: options.customResolvers },
  }} satisfies AuditResult;
}

/** Formata FQDN para exibição (evita duplicação se name já for FQDN) */
function formatFqdn(record: AuditResult["records"][0]["record"]): string {
  const name = record.name;
  const zone = record.zone_name;

  if (name === "@" || name === "") {
    return zone;
  }

  // Se o nome já termina com o zone_name, já é FQDN completo
  if (name.endsWith(`.${zone}`) || name === zone) {
    return name.replace(/\.+$/, "");
  }

  return `${name}.${zone}`.replace(/\.+$/, "");
}

function printSummary(summary: AuditResult["summary"]) {
  console.log(chalk.bold("\n📊 RESUMO DA AUDITORIA"));
  console.log(chalk.gray("─".repeat(50)));
  console.log(`Domínio: ${chalk.cyan(summary.zoneName)}`);
  console.log(`Zone ID: ${chalk.gray(summary.zoneId)}`);
  console.log(`Total: ${summary.totalRecords} | Válidos: ${chalk.green(summary.validRecords)} | Críticos: ${chalk.red(summary.bySeverity.CRITICAL)} | Altos: ${chalk.yellow(summary.bySeverity.HIGH)} | Médios: ${chalk.blue(summary.bySeverity.MEDIUM)} | Baixos: ${chalk.cyan(summary.bySeverity.LOW)}`);
  console.log(chalk.gray("─".repeat(50)));
}

function printIssues(results: AuditResult["records"]) {
  const critical = results.filter(r => r.severity === "CRITICAL" || r.severity === "HIGH");
  const warnings = results.filter(r => r.severity === "MEDIUM" || r.severity === "LOW");

  if (critical.length > 0) {
    console.log(chalk.red.bold("\n🚨 ISSUES CRÍTICOS/ALTOS"));
    console.log(chalk.red("─".repeat(50)));
    for (const r of critical) {
      const name = formatFqdn(r.record);
      console.log(chalk.red(`  ${r.classification} | ${name} (${r.record.type})`));
      console.log(chalk.gray(`    Cloudflare: ${r.record.content} | Público: ${r.resolution.errorCode ?? "OK"}`));
      for (const rec of r.recommendations.slice(0, 2)) {
        console.log(chalk.yellow(`    → ${rec}`));
      }
    }
  }

  if (warnings.length > 0) {
    console.log(chalk.yellow.bold("\n⚠️  AVISOS"));
    console.log(chalk.yellow("─".repeat(50)));
    for (const r of warnings.slice(0, 10)) {
      const name = formatFqdn(r.record);
      console.log(chalk.yellow(`  ${r.classification} | ${name} (${r.record.type})`));
      for (const rec of r.recommendations.slice(0, 1)) {
        console.log(chalk.gray(`    → ${rec}`));
      }
    }
    if (warnings.length > 10) {
      console.log(chalk.gray(`    ... e mais ${warnings.length - 10} avisos`));
    }
  }
}

// CLI Commands
program
  .name("cf-dns-audit")
  .description("Auditoria de DNS Cloudflare - encontra registros inválidos, órfãos e parking")
  .version(VERSION)
  .option("-t, --token <token>", "Cloudflare API Token (ou use CLOUDFLARE_API_TOKEN env)")
  .option("-a, --account <id>", "Account ID (opcional)")
  .option("-r, --resolvers <list>", "Resolvers DNS (comma-separated)", "1.1.1.1,8.8.8.8,9.9.9.9")
  .option("--timeout <ms>", "Timeout DNS em ms", "5000")
  .option("--concurrent <n>", "Concorrência máxima", "10")
  .option("--http-check", "Verificar HTTP/HTTPS nos IPs")
  .option("--no-follow-cname", "Não seguir cadeia CNAME")
  .option("--no-public-dns", "Não comparar com DNS público");

program
  .command("audit <zone>")
  .description("Audita uma zona (domínio ou Zone ID)")
  .option("-n, --name <name>", "Nome do domínio (se passou Zone ID)")
  .option("--only-types <types>", "Filtrar tipos (ex: A,CNAME,MX)")
  .option("--no-proxied", "Ignorar registros com proxy")
  .option("-o, --output <file>", "Salvar relatório em arquivo")
  .option("-f, --format <fmt>", "Formato: markdown, html, csv, json", "markdown")
  .action(async (zone, opts) => {
    await init();

    let zoneId: string | undefined;
    let zoneName: string | undefined;

    if (zone.match(/^[a-f0-9]{32}$/)) {
      // Passou Zone ID
      zoneId = zone;
      zoneName = opts.name;
    } else {
      // Passou nome do domínio - resolve para Zone ID
      console.log(chalk.cyan(`🔍 Buscando Zone ID para ${zone}...`));
      const zoneInfo = await cfClient.getZone(zone);
      zoneId = zoneInfo.id;
      zoneName = zoneInfo.name;
      console.log(chalk.green(`   Encontrado: ${zoneName} (${zoneId})`));
    }

    const options = {
      onlyTypes: opts.onlyTypes?.split(","),
      includeProxied: opts.proxied !== false,
      followCname: opts.followCname !== false,
      checkPublicDns: opts.publicDns !== false,
    };

    const result = await auditZone(zoneId!, zoneName, options);
    printSummary(result.summary);
    printIssues(result.records);

    // Exporta se pediu
    if (opts.output) {
      let content: string;
      switch (opts.format) {
        case "markdown": content = generateMarkdownReport(result); break;
        case "html": content = generateHtmlReport(result); break;
        case "csv": content = generateCsvReport(result); break;
        case "json": content = JSON.stringify(result, null, 2); break;
        default: content = generateMarkdownReport(result);
      }
      await fs.writeFile(opts.output, content);
      console.log(chalk.green(`\n✅ Relatório salvo em: ${opts.output}`));
    }
  });

program
  .command("list-zones")
  .description("Lista todas as zonas acessíveis")
  .option("--per-page <n>", "Por página", "50")
  .action(async (opts) => {
    await init();
    const zones = await cfClient.listZones({ perPage: parseInt(opts.perPage) });

    console.log(chalk.bold("\n📋 ZONAS DISPONÍVEIS\n"));
    for (const z of zones) {
      console.log(`  ${chalk.cyan(z.name)} ${chalk.gray(`(${z.id})`)} - ${z.status} - ${z.plan?.name ?? "Free"}`);
    }
    console.log();
  });

program
  .command("check-record <zone> <recordId>")
  .description("Verifica um registro específico")
  .action(async (zone, recordId) => {
    await init();
    const zoneId = zone.match(/^[a-f0-9]{32}$/) ? zone : (await cfClient.getZone(zone)).id;
    const record = await cfClient.getRecord(zoneId, recordId);
    const resolution = await dnsResolver.resolve(record, true);
    const analysis = analyzer.analyze(record, resolution);

    const name = record.name === "@" ? record.zone_name : `${record.name}.${record.zone_name}`;
    console.log(chalk.bold(`\n📋 ${name} (${record.type})`));
    console.log(chalk.gray("─".repeat(50)));
    console.log(`Valor CF:  ${chalk.cyan(record.content)}`);
    console.log(`TTL:       ${record.ttl}s`);
    console.log(`Proxy:     ${record.proxied ? chalk.hex("#FFA500")("Ativo") : chalk.green("DNS Only")}`);
    console.log(`Resolução: ${resolution.resolved ? chalk.green("OK") : chalk.red("Falhou")} (${resolution.errorCode ?? "OK"})`);
    if (resolution.answers) {
      for (const a of resolution.answers) {
        console.log(`  ${a.type}: ${chalk.cyan(a.value)} (TTL: ${a.ttl})`);
      }
    }
    console.log(`\nClassificação: ${analysis.classification} (${analysis.severity})`);
    console.log(`Detalhes: ${analysis.details}`);
    if (analysis.recommendations.length > 0) {
      console.log(chalk.yellow("\nRecomendações:"));
      for (const r of analysis.recommendations) {
        console.log(`  → ${r}`);
      }
    }
  });

program
  .command("bulk <zones...>")
  .description("Audita múltiplas zonas (formato: zoneId[:nome])")
  .option("-o, --output-dir <dir>", "Diretório para relatórios")
  .option("-f, --format <fmt>", "Formato: markdown, html, csv", "markdown")
  .action(async (zones, opts) => {
    await init();

    const parsed = zones.map((z: string) => {
      const [id, name] = z.split(":");
      return { zoneId: id, zoneName: name };
    });

    console.log(chalk.bold(`\n📦 Auditoria em lote: ${parsed.length} zonas\n`));

    for (const { zoneId, zoneName } of parsed) {
      try {
        const result = await auditZone(zoneId, zoneName);
        printSummary(result.summary);

        if (opts.outputDir) {
          await fs.mkdir(opts.outputDir, { recursive: true });
          const fileName = `dns-audit-${zoneName ?? zoneId}-${new Date().toISOString().split("T")[0]}.${opts.format}`;
          const filePath = path.join(opts.outputDir, fileName);
          let content: string;
          switch (opts.format) {
            case "markdown": content = generateMarkdownReport(result); break;
            case "html": content = generateHtmlReport(result); break;
            case "csv": content = generateCsvReport(result); break;
            default: content = generateMarkdownReport(result);
          }
          await fs.writeFile(filePath, content);
          console.log(chalk.green(`  ✅ Salvo: ${filePath}`));
        }
      } catch (error: any) {
        console.log(chalk.red(`  ❌ ${zoneName ?? zoneId}: ${error.message}`));
      }
    }
  });

program
  .command("validate-token")
  .description("Valida o token Cloudflare configurado")
  .action(async () => {
    await init();
    const validation = await cfClient.validateToken();
    if (validation.valid) {
      console.log(chalk.green("✅ Token válido!"));
      console.log("Permissões:", validation.permissions.join(", "));
    } else {
      console.log(chalk.red("❌ Token inválido:"), validation.error);
    }
  });

// Help customizado
program.addHelpText("after", `
${chalk.bold("Exemplos:")}
  $ cf-dns-audit audit exemplo.com
  $ cf-dns-audit audit abc123... -n exemplo.com --output relatorio.html -f html
  $ cf-dns-audit audit exemplo.com --only-types A,CNAME --no-proxied
  $ cf-dns-audit list-zones
  $ cf-dns-audit bulk zone1:site1.com zone2:site2.com -o ./relatorios -f html
  $ cf-dns-audit check-record exemplo.com abc123-record-id

${chalk.bold("Variáveis de ambiente:")}
  CLOUDFLARE_API_TOKEN    Token com permissão Zone:DNS:Read
  CLOUDFLARE_ACCOUNT_ID   Account ID (opcional)
  DNS_RESOLVERS           Resolvers DNS (padrão: 1.1.1.1,8.8.8.8,9.9.9.9)
  DNS_TIMEOUT_MS          Timeout em ms (padrão: 5000)
  MAX_CONCURRENT          Concorrência (padrão: 10)
  HTTP_CHECK_ENABLED      true/false (padrão: false)
`);

program.parse();