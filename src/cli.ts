#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { basename, dirname, join, posix, relative, resolve, sep } from "node:path";
import { DEFAULT_IGNORED_NAMES, hashLocalSkill, type CanonicalSkillHash, type RawSkillFile } from "./hash.js";
import { scanSkillFiles, type ScanResult } from "./scanner.js";
import {
  buildSkillMerkleTree,
  verifySkillMerkleProof,
  type SkillProofRecord,
  type SkillRegistryLeaf,
} from "./merkle.js";
import {
  evaluateContinuity,
  extractPayMetadata,
  probeHttp402PayTo,
  RISK_BIT_DYNAMIC_DNS_HOST,
} from "./pay.js";
import {
  DEFAULT_SOLANA_FOUNDATION_REPOS,
  discoverSkillsInRepo,
  fetchGitHubSkill,
  parseGitHubTarget,
} from "./github.js";
import {
  AttestorRole,
  type SolanaCluster,
  type TrustedIssuer,
  type TrustedRegistryRootIssuer,
  readmeBadgeMarkdown,
  roleLabel,
  solscanAccountUrl,
} from "./schema.js";
import {
  attestSkill,
  createAndSaveKeypair,
  createClient,
  deriveRegistryRootPda,
  deriveSkillPdaAddress,
  initIssuer,
  initRegistryRootIssuer,
  loadKeypairFromFile,
  parseAddress,
  publishRegistryRoot,
  revokeSkill,
  verifySkillAgainstSnapshot,
  verifySkillOnChain,
} from "./sas.js";
import {
  DEFAULT_CONFIG_FILENAME,
  loadConfig,
  loadSourcesFile,
  saveConfig,
  toTrustedIssuers,
  toTrustedRootIssuers,
} from "./config.js";

function parseArgs(argv: string[]): {
  command: string;
  positionals: string[];
  flags: Record<string, string | boolean>;
} {
  const command = argv[0] ?? "help";
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};

  for (let i = 1; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith("--")) {
      const eqIdx = token.indexOf("=");
      if (eqIdx > 2) {
        flags[token.slice(2, eqIdx)] = token.slice(eqIdx + 1);
      } else {
        const key = token.slice(2);
        const next = argv[i + 1];
        if (next && !next.startsWith("--")) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positionals.push(token);
    }
  }
  return { command, positionals, flags };
}

function getStringFlag(flags: Record<string, string | boolean>, key: string): string | undefined {
  const val = flags[key];
  return typeof val === "string" ? val : undefined;
}

function getCluster(flags: Record<string, string | boolean>, fallback: SolanaCluster = "mainnet-beta"): SolanaCluster {
  const raw = getStringFlag(flags, "cluster") ?? process.env.SOLANA_CLUSTER ?? fallback;
  if (raw !== "devnet" && raw !== "mainnet-beta") {
    throw new Error(`Invalid --cluster "${raw}". Expected "devnet" or "mainnet-beta".`);
  }
  return raw;
}

function parseRole(raw?: string): AttestorRole {
  switch ((raw ?? "curator").toLowerCase()) {
    case "publisher":
      return AttestorRole.Publisher;
    case "curator":
      return AttestorRole.Curator;
    case "auditor":
      return AttestorRole.Auditor;
    case "oidc-relayer":
    case "relayer":
      return AttestorRole.OidcRelayer;
    default:
      throw new Error(`Invalid --role "${raw}". Expected publisher|curator|auditor|oidc-relayer.`);
  }
}

function collectLocalRawFiles(targetPath: string): RawSkillFile[] {
  const st = statSync(targetPath);
  if (st.isFile()) {
    return [{ path: basename(targetPath), content: readFileSync(targetPath) }];
  }
  const out: RawSkillFile[] = [];
  function walk(dir: string) {
    for (const d of readdirSync(dir, { withFileTypes: true })) {
      if (DEFAULT_IGNORED_NAMES.has(d.name)) continue;
      const full = join(dir, d.name);
      if (d.isDirectory()) walk(full);
      else if (d.isFile()) {
        out.push({
          path: relative(targetPath, full).split(sep).join(posix.sep),
          content: readFileSync(full),
        });
      }
    }
  }
  walk(targetPath);
  return out;
}

async function resolveSkillInput(target: string): Promise<{
  source: "local" | "github";
  repo: string;
  skillPath: string;
  commitSha: string;
  hash: CanonicalSkillHash;
  scan: ScanResult;
  serviceUrl: string;
  hostRiskFlags: number;
  hostRiskWarnings: string[];
  rawFiles: RawSkillFile[];
}> {
  if (existsSync(target)) {
    const hash = hashLocalSkill(target);
    const rawFiles = collectLocalRawFiles(target);
    const scan = scanSkillFiles(rawFiles);
    const pay = extractPayMetadata(rawFiles);
    return {
      source: "local",
      repo: "local",
      skillPath: target,
      commitSha: "local",
      hash,
      scan,
      serviceUrl: pay.serviceUrl,
      hostRiskFlags: pay.hostRiskFlags,
      hostRiskWarnings: pay.hostRiskWarnings,
      rawFiles,
    };
  }

  const gh = parseGitHubTarget(target);
  if (!gh) {
    throw new Error(`Target "${target}" is neither an existing local path nor a valid GitHub repo/URL.`);
  }
  const fetched = await fetchGitHubSkill(gh);
  const pay = extractPayMetadata(fetched.files);
  return {
    source: "github",
    repo: fetched.repo,
    skillPath: fetched.skillPath,
    commitSha: fetched.commitSha,
    hash: fetched.hash,
    scan: fetched.scan,
    serviceUrl: pay.serviceUrl,
    hostRiskFlags: pay.hostRiskFlags,
    hostRiskWarnings: pay.hostRiskWarnings,
    rawFiles: fetched.files,
  };
}

function resolveIssuers(flags: Record<string, string | boolean>): {
  issuers: TrustedIssuer[];
  rootIssuers: TrustedRegistryRootIssuer[];
  cluster: SolanaCluster;
  rpcUrl?: string;
} {
  const configPath = getStringFlag(flags, "config");
  const cfg = loadConfig(configPath);
  const cluster = getCluster(flags, cfg?.cluster ?? "mainnet-beta");
  const rpcUrl = getStringFlag(flags, "rpc") ?? cfg?.rpcUrl;

  const credFlag = getStringFlag(flags, "credential");
  const schemaFlag = getStringFlag(flags, "schema");
  const rootSchemaFlag = getStringFlag(flags, "root-schema");
  const issuerName = getStringFlag(flags, "issuer-name") ?? "cli-issuer";

  const issuers: TrustedIssuer[] = [];
  const rootIssuers: TrustedRegistryRootIssuer[] = [];

  if (credFlag && schemaFlag) {
    issuers.push({
      name: issuerName,
      credential: parseAddress(credFlag),
      schema: parseAddress(schemaFlag),
    });
  }
  if (credFlag && rootSchemaFlag) {
    rootIssuers.push({
      name: issuerName,
      credential: parseAddress(credFlag),
      rootSchema: parseAddress(rootSchemaFlag),
    });
  }

  if (issuers.length === 0 && rootIssuers.length === 0 && cfg) {
    issuers.push(...toTrustedIssuers(cfg));
    rootIssuers.push(...toTrustedRootIssuers(cfg));
  }

  return { cluster, rpcUrl, issuers, rootIssuers };
}

function printHelp(): void {
  console.log(`sol-skill-verify — Onchain verification CLI for Solana SKILL.md and PAY.md bundles (SAS)

USAGE:
  sol-skill-verify <command> [options]

COMMANDS:
  init                      Create or reuse a SAS Credential and SkillRegistryRootV1 Schema (~0.00385 SOL rent)
    --name <issuer-name>      Credential name (default: "sol-skill-verify")
    --keypair <path>          Solana JSON keypair path
    --create-keypair          Generate a new keypair at --keypair if missing
    --with-individual         Also initialize per-skill SkillVerificationV1 Schema
    --cluster <net>           mainnet-beta (default) | devnet
    --out <path>              Save issuer config JSON (default: sol-skill-verify.json)

  snapshot                  Build and anchor a 1-PDA Merkle snapshot across tracked skill repos (~0.003 SOL rent)
    --sources <path>          Declarative repository list JSON (default: sources.json)
    --repos <a/b,c/d>         Override repositories inline (comma-separated)
    --out-dir <dir>           Output directory for registry.json, REGISTRY.md, and proofs/<sha256>.json
    --manifest-uri <url>      Public base URL where <out-dir> is hosted (stored in Root PDA)
    --baseline <path>         Previous registry.json for continuity and quarantine checks
    --no-probe-402            Skip live HTTP 402 Solana payTo probing on PAY.md bundles
    --approve-changes         Allow service_url and payTo changes instead of quarantining them
    --fail-on-quarantine      Exit with code 2 if any skills are quarantined (for CI alerts)
    --limit <n>               Max skills to fetch (for quick tests)
    --dry-run                 Build Merkle tree and sharded proofs locally without sending a transaction
    --keypair <path>          Authorized issuer signer (required unless --dry-run)
    --config <path>           Issuer config JSON (default: sol-skill-verify.json)
    --cluster <net>           mainnet-beta (default) | devnet

  verify <path-or-github>   Read-only onchain verification (no wallet, no transaction fee)
    --config <path>           Issuer keyring config (auto-detects 1-PDA Root or per-skill PDA)
    --credential <addr>       Trusted issuer Credential PDA
    --root-schema <addr>      Trusted issuer SkillRegistryRootV1 Schema PDA (1-PDA Merkle mode)
    --schema <addr>           Trusted issuer SkillVerificationV1 Schema PDA (per-skill PDA mode)
    --proofs-dir <dir>        Local directory containing <sha256>.json proofs (optional)
    --offline-root <hex>      Verify locally against an explicit Merkle root hex (no RPC)
    --cluster <net>           mainnet-beta (default) | devnet
    --json                    Machine-readable JSON output

  hash <path-or-github>     Compute canonical sol-skill-verify:v1 SHA-256 and static safety scan
    --manifest                Print exact canonical manifest string
    --probe-402               Also probe live HTTP 402 Solana payTo wallet for PAY.md bundles

  attest <path-or-github>   Create an individual per-skill SAS Attestation PDA
  revoke <pda|sha|target>   Close an individual SAS Attestation PDA onchain (reclaims rent)
`);
}

async function cmdInit(flags: Record<string, string | boolean>) {
  const cluster = getCluster(flags, "mainnet-beta");
  const rpcUrl = getStringFlag(flags, "rpc");
  const keypairPath = getStringFlag(flags, "keypair");
  if (!keypairPath) throw new Error("--keypair <path> is required for `init`.");

  const credentialName = getStringFlag(flags, "name") ?? "sol-skill-verify";
  const createIfMissing = Boolean(flags["create-keypair"]);
  const withIndividual = Boolean(flags["with-individual"]);

  const signer = createIfMissing
    ? await createAndSaveKeypair(keypairPath)
    : await loadKeypairFromFile(keypairPath);

  const client = createClient(cluster, rpcUrl);
  const rootInit = await initRegistryRootIssuer({
    client,
    authority: signer,
    credentialName,
  });

  let individualSchema: string | undefined;
  if (withIndividual) {
    const indInit = await initIssuer({
      client,
      authority: signer,
      credentialName,
    });
    individualSchema = indInit.schema;
  }

  const outPath = getStringFlag(flags, "out") ?? DEFAULT_CONFIG_FILENAME;
  saveConfig(outPath, {
    cluster,
    ...(rpcUrl ? { rpcUrl } : {}),
    issuers: [
      {
        name: credentialName,
        credential: rootInit.credential,
        rootSchema: rootInit.rootSchema,
        rootPda: rootInit.rootPda,
        ...(individualSchema ? { schema: individualSchema } : {}),
      },
    ],
  });

  console.log(`Cluster:      ${cluster} (${client.rpcUrl})`);
  console.log(`Authority:    ${signer.address}`);
  console.log(`Credential:   ${rootInit.credential} (${rootInit.credentialCreated ? "created" : "existing"})`);
  console.log(`  Solscan:    ${rootInit.credentialSolscan}`);
  console.log(`Root Schema:  ${rootInit.rootSchema} (${rootInit.rootSchemaCreated ? "created" : "existing"})`);
  console.log(`  Solscan:    ${rootInit.rootSchemaSolscan}`);
  console.log(`1-PDA Root:   ${rootInit.rootPda}`);
  console.log(`  Solscan:    ${rootInit.rootPdaSolscan}`);
  if (individualSchema) {
    console.log(`Skill Schema: ${individualSchema}`);
  }
  console.log(`Config:       ${resolve(outPath)}`);
}

async function cmdHash(positionals: string[], flags: Record<string, string | boolean>) {
  const target = positionals[0];
  if (!target) throw new Error("Usage: sol-skill-verify hash <path-or-github>");

  const resolved = await resolveSkillInput(target);
  const { issuers, rootIssuers, cluster } = resolveIssuers(flags);

  console.log(`Spec:           ${resolved.hash.spec}`);
  console.log(`Source:         ${resolved.source === "github" ? `${resolved.repo}:${resolved.skillPath}@${resolved.commitSha}` : resolved.skillPath}`);
  console.log(`Files:          ${resolved.hash.files.length}`);
  if (resolved.serviceUrl) {
    console.log(`PAY service_url:${resolved.serviceUrl}`);
  }
  const combinedRisk = resolved.scan.riskFlags | resolved.hostRiskFlags;
  console.log(`content_sha256: ${resolved.hash.contentSha256Hex}`);
  console.log(`Static scan:    ${resolved.scan.passed ? "PASS" : "FAIL"} (risk_flags=${combinedRisk}, findings=${resolved.scan.findings.length + resolved.hostRiskWarnings.length})`);

  for (const w of resolved.hostRiskWarnings) {
    console.log(`  [DOMAIN] ${w}`);
  }
  for (const f of resolved.scan.findings) {
    console.log(`  [${f.severity.toUpperCase()}] ${f.file}:${f.line} (${f.ruleId}) ${f.message}`);
  }

  if (flags["probe-402"] && resolved.serviceUrl) {
    const payMeta = extractPayMetadata(resolved.rawFiles);
    const probe = await probeHttp402PayTo(payMeta);
    console.log(
      `HTTP 402 probe: status=${probe.httpStatus ?? "err"} protocol=${probe.protocol} pay_to=${probe.payToCanonical || "(none)"} (${probe.latencyMs}ms)`,
    );
  }

  for (const issuer of rootIssuers) {
    const { rootPda } = await deriveRegistryRootPda({
      credential: issuer.credential,
      rootSchema: issuer.rootSchema,
    });
    console.log(`1-PDA Root (${issuer.name}): ${rootPda} (${solscanAccountUrl(rootPda, cluster)})`);
  }

  for (const issuer of issuers) {
    const { pda } = await deriveSkillPdaAddress({
      credential: issuer.credential,
      schema: issuer.schema,
      contentSha256Bytes: resolved.hash.contentSha256Bytes,
    });
    console.log(`Per-skill PDA (${issuer.name}): ${pda} (${solscanAccountUrl(pda, cluster)})`);
  }

  if (flags.manifest) {
    console.log("\n--- Canonical Manifest ---");
    process.stdout.write(resolved.hash.manifest);
  }
}

interface RegistryManifestFile {
  spec: string;
  cluster: SolanaCluster;
  generatedAt: string;
  merkleRoot: string;
  skillCount: number;
  manifestUri: string;
  rootPda?: string;
  rootSolscanUrl?: string;
  snapshotSeq?: string;
  issuer?: {
    name: string;
    credential: string;
    rootSchema: string;
  };
  quarantined: Array<{
    repo: string;
    skillPath: string;
    reason: string;
    detail: string;
  }>;
  skills: SkillRegistryLeaf[];
}

async function mapWithConcurrency<T, R>(
  items: T[],
  concurrency: number,
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let nextIdx = 0;
  async function worker() {
    while (nextIdx < items.length) {
      const idx = nextIdx++;
      results[idx] = await fn(items[idx]);
    }
  }
  await Promise.all(
    Array.from({ length: Math.min(concurrency, items.length) }, () => worker()),
  );
  return results;
}

async function cmdSnapshot(flags: Record<string, string | boolean>) {
  const dryRun = Boolean(flags["dry-run"]);
  const approveChanges = Boolean(flags["approve-changes"]);
  const probe402 = !Boolean(flags["no-probe-402"]);
  const failOnQuarantine = Boolean(flags["fail-on-quarantine"]);
  const reposRaw = getStringFlag(flags, "repos");
  const sourcesPath = getStringFlag(flags, "sources");
  const repos = reposRaw
    ? reposRaw.split(",").map((s) => s.trim()).filter(Boolean)
    : loadSourcesFile(sourcesPath) ?? DEFAULT_SOLANA_FOUNDATION_REPOS;
  const limitRaw = getStringFlag(flags, "limit");
  const limit = limitRaw ? Number.parseInt(limitRaw, 10) : Infinity;

  const outDir = resolve(getStringFlag(flags, "out-dir") ?? "registry/snapshot");
  const proofsDir = join(outDir, "proofs");
  const manifestUri =
    getStringFlag(flags, "manifest-uri") ??
    "https://raw.githubusercontent.com/0sumTX/sol-skill-verify/main/registry/snapshot";

  const { rootIssuers, cluster, rpcUrl } = resolveIssuers(flags);
  const rootIssuer = rootIssuers[0];

  if (!dryRun && (!rootIssuer || !getStringFlag(flags, "keypair"))) {
    throw new Error(
      "Live snapshot publishing requires --keypair and a root issuer (--config or --credential/--root-schema). Use --dry-run to build locally.",
    );
  }

  // Load previous baseline for PAY.md service_url & payTo continuity checks
  const baselinePath = getStringFlag(flags, "baseline") ?? join(outDir, "registry.json");
  let previousLeaves: SkillRegistryLeaf[] = [];
  if (existsSync(baselinePath)) {
    try {
      const prev = JSON.parse(readFileSync(baselinePath, "utf8")) as Partial<RegistryManifestFile>;
      if (Array.isArray(prev.skills)) {
        previousLeaves = prev.skills;
        console.log(`Loaded baseline (${previousLeaves.length} skills) from ${baselinePath}`);
      }
    } catch {
      console.warn(`Warning: could not parse baseline at ${baselinePath}; starting fresh.`);
    }
  }

  const fetchedSkills: Array<{
    skill: Awaited<ReturnType<typeof discoverSkillsInRepo>>["skills"][number];
    pay: ReturnType<typeof extractPayMetadata>;
  }> = [];

  const failedRepos: Array<{ repo: string; error: string }> = [];

  for (const repo of repos) {
    if (fetchedSkills.length >= limit) break;
    console.log(`Discovering skills in ${repo}...`);
    const remaining = Number.isFinite(limit) ? limit - fetchedSkills.length : Infinity;
    try {
      const discovered = await discoverSkillsInRepo(repo, undefined, remaining);
      console.log(
        `  Found ${discovered.totalDiscovered} skill bundle(s) at ${discovered.ref}@${discovered.commitSha.slice(0, 8)} (fetched ${discovered.skills.length})`,
      );

      for (const skill of discovered.skills) {
        fetchedSkills.push({ skill, pay: extractPayMetadata(skill.files) });
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      failedRepos.push({ repo, error: msg });
      console.warn(`  [WARN] Failed to fetch ${repo}: ${msg}`);
    }
  }

  if (failedRepos.length > 0 && !flags["allow-partial"]) {
    throw new Error(
      `Aborting snapshot: ${failedRepos.length} repo(s) failed to fetch (${failedRepos.map((f) => f.repo).join(", ")}). Refusing to rotate onchain root with a partial catalog (set GITHUB_TOKEN or pass --allow-partial).`,
    );
  }

  let probedPayToCount = 0;
  let dynamicDnsCount = 0;

  if (probe402) {
    const payCount = fetchedSkills.filter((f) => Boolean(f.pay.serviceUrl)).length;
    if (payCount > 0) {
      console.log(`Probing live HTTP 402 Solana payTo wallets for ${payCount} PAY.md provider(s)...`);
    }
  }

  const candidates = await mapWithConcurrency(fetchedSkills, 12, async ({ skill, pay }) => {
    let payTo = "";
    if (probe402 && pay.serviceUrl) {
      const probe = await probeHttp402PayTo(pay, 5000);
      payTo = probe.payToCanonical;
      if (payTo) probedPayToCount++;
    }
    const combinedRiskFlags = skill.scan.riskFlags | pay.hostRiskFlags;
    if ((pay.hostRiskFlags & RISK_BIT_DYNAMIC_DNS_HOST) !== 0) {
      dynamicDnsCount++;
      console.warn(
        `  [FLAG:dynamic-dns] ${skill.repo}:${skill.skillPath} (${pay.serviceUrl})`,
      );
    }

    return {
      scanPassed: skill.scan.passed,
      leaf: {
        repo: skill.repo,
        skill_path: skill.skillPath,
        commit_sha: skill.commitSha,
        content_sha256: skill.hash.contentSha256Hex,
        service_url: pay.serviceUrl,
        pay_to: payTo,
        risk_flags: combinedRiskFlags,
        version: `${skill.ref}@${skill.commitSha.slice(0, 8)}`,
      } satisfies SkillRegistryLeaf,
    };
  });

  if (probe402) {
    console.log(
      `  HTTP 402 probe complete: pinned live Solana payTo wallet for ${probedPayToCount} provider(s), flagged ${dynamicDnsCount} dynamic-DNS host(s).`,
    );
  }

  const continuity = evaluateContinuity({
    previousLeaves,
    candidates,
    allowUrlChanges: approveChanges,
    allowPayToChanges: approveChanges,
  });

  if (continuity.quarantined.length > 0) {
    console.warn(`\nQUARANTINED ${continuity.quarantined.length} skill(s) (excluded from Merkle root):`);
    for (const q of continuity.quarantined) {
      console.warn(`  [QUARANTINE:${q.reason}] ${q.repo}:${q.skillPath} — ${q.detail}`);
    }
  }

  if (continuity.approved.length === 0) {
    throw new Error("No approved skills left to include in Merkle snapshot.");
  }

  const tree = buildSkillMerkleTree(continuity.approved);

  let rootPda: string | undefined;
  let rootSolscanUrl: string | undefined;
  let snapshotSeq: string | undefined;

  if (rootIssuer) {
    const derived = await deriveRegistryRootPda({
      credential: rootIssuer.credential,
      rootSchema: rootIssuer.rootSchema,
    });
    rootPda = derived.rootPda;
    rootSolscanUrl = solscanAccountUrl(rootPda, cluster);
  }

  if (!dryRun && rootIssuer) {
    const signer = await loadKeypairFromFile(getStringFlag(flags, "keypair")!);
    const client = createClient(cluster, rpcUrl);
    const pub = await publishRegistryRoot({
      client,
      signer,
      credential: rootIssuer.credential,
      rootSchema: rootIssuer.rootSchema,
      merkleRootBytes: tree.rootBytes,
      skillCount: tree.leafCount,
      manifestUri,
    });
    rootPda = pub.rootPda;
    rootSolscanUrl = pub.solscanUrl;
    snapshotSeq = pub.snapshotSeq.toString();

    console.log(`\n=== PUBLISHED 1-PDA MERKLE ROOT ON SOLANA (${cluster}) ===`);
    console.log(`Status:         ${pub.alreadyCurrent ? "ALREADY CURRENT" : pub.rotated ? (pub.atomicRotation ? "ROTATED (1 ATOMIC TX)" : "ROTATED (2 TXS)") : "CREATED"}`);
    console.log(`Root PDA:       ${pub.rootPda}`);
    console.log(`Solscan PDA:    ${pub.solscanUrl}`);
    if (pub.txSolscanUrl) console.log(`Solscan Tx:     ${pub.txSolscanUrl}`);
    console.log(`Snapshot Seq:   #${pub.snapshotSeq.toString()}`);
    console.log(`Merkle Root:    ${pub.merkleRootHex}`);
    console.log(`Skills Covered: ${pub.skillCount}`);
  } else {
    console.log(`\n=== DRY-RUN MERKLE SNAPSHOT BUILT ===`);
    console.log(`Merkle Root:    ${tree.rootHex}`);
    console.log(`Skills Covered: ${tree.leafCount} (added=${continuity.addedCount}, updated=${continuity.updatedCount}, unchanged=${continuity.unchangedCount}, quarantined=${continuity.quarantined.length})`);
    if (rootPda && rootSolscanUrl) {
      console.log(`Target 1-PDA:   ${rootPda} (${rootSolscanUrl})`);
    }
  }

  // Write sharded ~1KB proof files: <outDir>/proofs/<content_sha256>.json
  // Prune any stale proof files from previous snapshots so revoked proofs are removed cleanly.
  mkdirSync(proofsDir, { recursive: true });
  const activeProofFiles = new Set<string>();
  for (const record of tree.records) {
    const filename = `${record.leaf.content_sha256}.json`;
    activeProofFiles.add(filename);
    writeFileSync(join(proofsDir, filename), `${JSON.stringify(record, null, 2)}\n`, "utf8");
  }
  for (const existingFile of readdirSync(proofsDir)) {
    if (existingFile.endsWith(".json") && !activeProofFiles.has(existingFile)) {
      unlinkSync(join(proofsDir, existingFile));
    }
  }

  const manifestObj: RegistryManifestFile = {
    spec: "sol-skill-verify:merkle:v1",
    cluster,
    generatedAt: new Date().toISOString(),
    merkleRoot: tree.rootHex,
    skillCount: tree.leafCount,
    manifestUri,
    ...(rootPda ? { rootPda } : {}),
    ...(rootSolscanUrl ? { rootSolscanUrl } : {}),
    ...(snapshotSeq ? { snapshotSeq } : {}),
    ...(rootIssuer
      ? {
          issuer: {
            name: rootIssuer.name,
            credential: rootIssuer.credential,
            rootSchema: rootIssuer.rootSchema,
          },
        }
      : {}),
    quarantined: continuity.quarantined.map((q) => ({
      repo: q.repo,
      skillPath: q.skillPath,
      reason: q.reason,
      detail: q.detail,
    })),
    skills: tree.records.map((r) => r.leaf),
  };

  const registryJsonPath = join(outDir, "registry.json");
  writeFileSync(registryJsonPath, `${JSON.stringify(manifestObj, null, 2)}\n`, "utf8");

  // Write standalone quarantine alert payload for GitHub Actions / webhooks
  const quarantineAlertPath = join(outDir, "quarantine-alert.json");
  writeFileSync(
    quarantineAlertPath,
    `${JSON.stringify({ generatedAt: manifestObj.generatedAt, count: continuity.quarantined.length, quarantined: manifestObj.quarantined }, null, 2)}\n`,
    "utf8",
  );

  // Write human-readable Markdown registry table (SKILL.md-first, with PAY.md enrichment when present)
  const skillMdCount = tree.records.filter((r) => !r.leaf.service_url).length;
  const payMdCount = tree.records.length - skillMdCount;
  const mdLines = [
    `# Solana Ecosystem Verified Skill Snapshot (${cluster})`,
    "",
    `- **Total Skills Verified:** \`${tree.leafCount}\` (\`${skillMdCount}\` \`SKILL.md\` + \`${payMdCount}\` \`PAY.md\`, anchored in **1 single SAS PDA**, ~0.003 SOL total)`,
    `- **Live HTTP 402 \`payTo\` Wallets Pinned:** \`${probedPayToCount}\``,
    `- **Dynamic-DNS Hosts Flagged:** \`${dynamicDnsCount}\``,
    `- **Merkle Root:** \`${tree.rootHex}\``,
    `- **Generated:** \`${manifestObj.generatedAt}\``,
    ...(rootPda && rootSolscanUrl
      ? [`- **Live Onchain Root PDA:** [\`${rootPda}\`](${rootSolscanUrl})`]
      : []),
    ...(continuity.quarantined.length > 0
      ? [
          "",
          `## Quarantined Changes (${continuity.quarantined.length})`,
          "",
          "| Repo | Skill Path | Reason | Detail |",
          "|---|---|---|---|",
          ...continuity.quarantined.map(
            (q) => `| \`${q.repo}\` | \`${q.skillPath}\` | \`${q.reason}\` | ${q.detail} |`,
          ),
        ]
      : []),
    "",
    "## Verified Skills",
    "",
    "| Type | Repo | Skill Path | Commit | Risk | Endpoint / 402 `payTo` | Proof |",
    "|---|---|---|---|---|---|---|",
    ...tree.records.map((r) => {
      const l = r.leaf;
      const kind = l.service_url ? "`PAY.md`" : "`SKILL.md`";
      const commitLink = `[\`${l.commit_sha.slice(0, 8)}\`](https://github.com/${l.repo}/commit/${l.commit_sha})`;
      const payToCell = l.pay_to
        ? l.pay_to
            .split(",")
            .map((addr) => `[\`${addr.slice(0, 4)}..${addr.slice(-4)}\`](${solscanAccountUrl(addr, "mainnet-beta")})`)
            .join(", ")
        : "";
      const extraCell = l.service_url
        ? payToCell
          ? `\`${l.service_url}\` → ${payToCell}`
          : `\`${l.service_url}\``
        : "—";
      const riskCell =
        l.risk_flags === 0
          ? "clean"
          : (l.risk_flags & RISK_BIT_DYNAMIC_DNS_HOST) !== 0
            ? `\`flag:${l.risk_flags} (ddns)\``
            : `\`flag:${l.risk_flags}\``;
      const hashLink = `[\`${r.proof.length}h\`](proofs/${l.content_sha256}.json)`;
      return `| ${kind} | \`${l.repo}\` | \`${l.skill_path}\` | ${commitLink} | ${riskCell} | ${extraCell} | ${hashLink} |`;
    }),
    "",
  ];
  const registryMdPath = join(outDir, "REGISTRY.md");
  writeFileSync(registryMdPath, `${mdLines.join("\n")}\n`, "utf8");

  console.log(`\nWrote sharded proofs: ${proofsDir} (${tree.records.length} files, ~1KB each)`);
  console.log(`Wrote manifest JSON:  ${registryJsonPath}`);
  console.log(`Wrote registry MD:    ${registryMdPath}`);

  if (failOnQuarantine && continuity.quarantined.length > 0) {
    console.error(`\nExiting with code 2 because --fail-on-quarantine is set (${continuity.quarantined.length} quarantined).`);
    process.exit(2);
  }
}

async function cmdVerify(positionals: string[], flags: Record<string, string | boolean>) {
  const target = positionals[0];
  if (!target) throw new Error("Usage: sol-skill-verify verify <path-or-github>");

  const resolved = await resolveSkillInput(target);
  const proofsDir = getStringFlag(flags, "proofs-dir");
  const offlineRoot = getStringFlag(flags, "offline-root");

  // Optional offline Merkle verification against an explicit root hex + local proofs dir
  if (offlineRoot) {
    if (!proofsDir) {
      throw new Error("--proofs-dir <dir> is required with --offline-root <hex>.");
    }
    const proofPath = join(proofsDir, `${resolved.hash.contentSha256Hex}.json`);
    if (!existsSync(proofPath)) {
      console.error(`UNVERIFIED (no local proof at ${proofPath})`);
      process.exit(1);
    }
    const record = JSON.parse(readFileSync(proofPath, "utf8")) as SkillProofRecord;
    const ok =
      record.leaf.content_sha256.toLowerCase() === resolved.hash.contentSha256Hex.toLowerCase() &&
      verifySkillMerkleProof(record.leaf, record.proof, offlineRoot);
    if (flags.json) {
      console.log(JSON.stringify({ verified: ok, mode: "offline-merkle", record }, null, 2));
    } else {
      console.log(
        ok
          ? `VERIFIED (offline Merkle proof, ${record.proof.length} hashes = ${record.proof.length * 32} B)`
          : `UNVERIFIED (Merkle proof mismatch against root ${offlineRoot})`,
      );
      if (ok) {
        console.log(`  Repo:       ${record.leaf.repo} (${record.leaf.skill_path})`);
        console.log(`  Commit SHA: ${record.leaf.commit_sha}`);
        if (record.leaf.service_url) console.log(`  PAY URL:    ${record.leaf.service_url}`);
        if (record.leaf.pay_to) console.log(`  402 payTo:  ${record.leaf.pay_to}`);
        console.log(`  Merkle Root:${offlineRoot}`);
      }
    }
    if (!ok) process.exit(1);
    return;
  }

  const { issuers, rootIssuers, cluster, rpcUrl } = resolveIssuers(flags);
  if (rootIssuers.length === 0 && issuers.length === 0) {
    throw new Error(
      "No trusted issuers configured. Pass --config, --credential + --root-schema, or --credential + --schema.",
    );
  }

  const client = createClient(cluster, rpcUrl);

  // Prefer 1-PDA Merkle Root verification when rootIssuers are configured
  if (rootIssuers.length > 0) {
    const report = await verifySkillAgainstSnapshot({
      client,
      contentSha256Hex: resolved.hash.contentSha256Hex,
      trustedRootIssuers: rootIssuers,
      localProofsDir: proofsDir,
      expectedRepo: resolved.source === "github" ? resolved.repo : getStringFlag(flags, "repo"),
      expectedCommitSha:
        resolved.source === "github" ? resolved.commitSha : getStringFlag(flags, "commit"),
    });

    if (flags.json) {
      console.log(
        JSON.stringify(
          report,
          (_k, v) => (typeof v === "bigint" ? v.toString() : v),
          2,
        ),
      );
    } else {
      console.log(
        report.verified
          ? `VERIFIED ON-CHAIN VIA 1-PDA MERKLE ROOT (${report.rpcLatencyMs}ms RPC + ${report.proofFetchMs}ms proof)`
          : `UNVERIFIED (${report.rpcLatencyMs}ms RPC read)`,
      );
      console.log(`Cluster:        ${report.cluster} (${report.rpcUrl})`);
      console.log(`content_sha256: ${report.contentSha256Hex}`);
      for (const m of report.matches) {
        console.log(`\n  Issuer:       ${m.issuerName} (snapshot #${m.snapshotSeq.toString()}, ${m.skillCount} skills)`);
        console.log(`  Repo:         ${m.proofRecord.leaf.repo} (${m.proofRecord.leaf.skill_path})`);
        console.log(`  Commit SHA:   ${m.proofRecord.leaf.commit_sha}`);
        if (m.proofRecord.leaf.service_url) {
          console.log(`  PAY URL:      ${m.proofRecord.leaf.service_url}`);
        }
        if (m.proofRecord.leaf.pay_to) {
          console.log(`  402 payTo:    ${m.proofRecord.leaf.pay_to}`);
        }
        console.log(`  Merkle Proof: ${m.proofRecord.proof.length} hashes (${m.proofRecord.proof.length * 32} B) -> root ${m.merkleRootHex.slice(0, 16)}...`);
        console.log(`  Root PDA:     ${m.rootPda}`);
        console.log(`  Solscan:      ${m.solscanUrl}`);
      }
      if (!report.verified) {
        for (const err of report.errors) console.log(`  ! ${err}`);
      }
    }
    if (!report.verified) process.exit(1);
    return;
  }

  // Fallback: individual per-skill PDA verification
  const report = await verifySkillOnChain({
    client,
    contentSha256Bytes: resolved.hash.contentSha256Bytes,
    contentSha256Hex: resolved.hash.contentSha256Hex,
    trustedIssuers: issuers,
    expectedRepo: resolved.source === "github" ? resolved.repo : getStringFlag(flags, "repo"),
    expectedCommitSha:
      resolved.source === "github" ? resolved.commitSha : getStringFlag(flags, "commit"),
  });

  if (flags.json) {
    console.log(
      JSON.stringify(
        report,
        (_k, v) => (typeof v === "bigint" ? v.toString() : v),
        2,
      ),
    );
  } else {
    console.log(
      report.verified
        ? `VERIFIED ON-CHAIN (${report.matches.length} attestation${report.matches.length === 1 ? "" : "s"}, ${report.rpcLatencyMs}ms read)`
        : `UNVERIFIED (0 valid attestations found, ${report.rpcLatencyMs}ms read)`,
    );
    console.log(`Cluster:        ${report.cluster} (${report.rpcUrl})`);
    console.log(`content_sha256: ${report.contentSha256Hex}`);
    for (const m of report.matches) {
      console.log(`\n  Issuer:     ${m.issuerName} (${roleLabel(m.payload.role)})`);
      console.log(`  Repo:       ${m.payload.repo} (${m.payload.skill_path})`);
      console.log(`  Commit SHA: ${m.payload.commit_sha}`);
      console.log(`  PDA:        ${m.attestationPda}`);
      console.log(`  Solscan:    ${m.solscanUrl}`);
    }
    if (!report.verified) {
      for (const err of report.errors) console.log(`  ! ${err}`);
    }
  }

  if (!report.verified) process.exit(1);
}

async function cmdAttest(positionals: string[], flags: Record<string, string | boolean>) {
  const target = positionals[0];
  if (!target) throw new Error("Usage: sol-skill-verify attest <path-or-github> --keypair <path>");

  const keypairPath = getStringFlag(flags, "keypair");
  if (!keypairPath) throw new Error("--keypair <path> is required for `attest`.");

  const { issuers, cluster, rpcUrl } = resolveIssuers(flags);
  if (issuers.length === 0) {
    throw new Error("No per-skill issuer configured. Pass --credential & --schema, or run `init --with-individual`.");
  }
  const issuer = issuers[0];

  const resolved = await resolveSkillInput(target);
  if (!resolved.scan.passed && !flags["allow-risk"]) {
    console.error("Refusing to attest skill with high-severity static scan findings (pass --allow-risk to override):");
    for (const f of resolved.scan.findings) {
      console.error(`  [${f.severity.toUpperCase()}] ${f.file}:${f.line} (${f.ruleId}) ${f.message}`);
    }
    process.exit(1);
  }

  const repo = getStringFlag(flags, "repo") ?? resolved.repo;
  const skillPath = getStringFlag(flags, "skill-path") ?? resolved.skillPath;
  const commitSha = getStringFlag(flags, "commit") ?? resolved.commitSha;
  const version =
    getStringFlag(flags, "version") ??
    (commitSha.length >= 8 ? commitSha.slice(0, 8) : "0.1.0");
  const role = parseRole(getStringFlag(flags, "role"));

  const signer = await loadKeypairFromFile(keypairPath);
  const client = createClient(cluster, rpcUrl);

  const result = await attestSkill({
    client,
    signer,
    credential: issuer.credential,
    schema: issuer.schema,
    contentSha256Bytes: resolved.hash.contentSha256Bytes,
    payload: {
      repo,
      skill_path: skillPath,
      commit_sha: commitSha,
      content_sha256: resolved.hash.contentSha256Hex,
      version,
      role,
      risk_flags: resolved.scan.riskFlags,
    },
  });

  console.log(`Status:         ${result.alreadyExisted ? "ALREADY ATTESTED" : "ATTESTED ON-CHAIN"}`);
  console.log(`Attestation PDA:${result.attestationPda}`);
  console.log(`Solscan PDA:    ${result.solscanUrl}`);
  if (result.txSolscanUrl) console.log(`Solscan Tx:     ${result.txSolscanUrl}`);
  console.log(`\nREADME Badge:\n${readmeBadgeMarkdown(result.attestationPda, cluster)}`);
}

async function cmdRevoke(positionals: string[], flags: Record<string, string | boolean>) {
  const target = positionals[0];
  if (!target) throw new Error("Usage: sol-skill-verify revoke <pda|sha256|path> --keypair <path>");

  const keypairPath = getStringFlag(flags, "keypair");
  if (!keypairPath) throw new Error("--keypair <path> is required for `revoke`.");

  const { issuers, cluster, rpcUrl } = resolveIssuers(flags);
  if (issuers.length === 0) {
    throw new Error("No per-skill issuer configured. Pass --credential & --schema.");
  }
  const issuer = issuers[0];

  let attestationPda;
  if (/^[0-9a-f]{64}$/i.test(target.replace(/^0x/, ""))) {
    const derived = await deriveSkillPdaAddress({
      credential: issuer.credential,
      schema: issuer.schema,
      contentSha256Bytes: Uint8Array.from(Buffer.from(target.replace(/^0x/, ""), "hex")),
    });
    attestationPda = derived.pda;
  } else if (existsSync(target) || parseGitHubTarget(target)) {
    const resolved = await resolveSkillInput(target);
    const derived = await deriveSkillPdaAddress({
      credential: issuer.credential,
      schema: issuer.schema,
      contentSha256Bytes: resolved.hash.contentSha256Bytes,
    });
    attestationPda = derived.pda;
  } else {
    attestationPda = parseAddress(target);
  }

  const signer = await loadKeypairFromFile(keypairPath);
  const client = createClient(cluster, rpcUrl);
  const res = await revokeSkill({
    client,
    signer,
    credential: issuer.credential,
    attestationPda,
  });

  if (!res.revoked) {
    console.log(`PDA ${res.attestationPda} does not exist on ${cluster}.`);
    return;
  }
  console.log(`REVOKED PDA: ${res.attestationPda}`);
  if (res.txSolscanUrl) console.log(`Solscan Tx:  ${res.txSolscanUrl}`);
}

async function main() {
  const { command, positionals, flags } = parseArgs(process.argv.slice(2));
  try {
    switch (command) {
      case "init":
        await cmdInit(flags);
        break;
      case "snapshot":
      case "sync-solana-foundation":
        await cmdSnapshot(flags);
        break;
      case "hash":
        await cmdHash(positionals, flags);
        break;
      case "verify":
        await cmdVerify(positionals, flags);
        break;
      case "attest":
        await cmdAttest(positionals, flags);
        break;
      case "revoke":
        await cmdRevoke(positionals, flags);
        break;
      case "help":
      case "--help":
      case "-h":
        printHelp();
        break;
      default:
        console.error(`Unknown command: ${command}\n`);
        printHelp();
        process.exit(1);
    }
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}

main();
