import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import type {
  SolanaCluster,
  TrustedIssuer,
  TrustedRegistryRootIssuer,
} from "./schema.js";
import { parseAddress } from "./sas.js";

export interface SkillVerifyConfig {
  cluster: SolanaCluster;
  rpcUrl?: string;
  issuers: Array<{
    name: string;
    credential: string;
    schema?: string;
    rootSchema?: string;
    rootPda?: string;
  }>;
}

export const DEFAULT_CONFIG_FILENAME = "sol-skill-verify.json";
export const DEFAULT_SOURCES_FILENAME = "sources.json";

export interface SkillSourcesFile {
  description?: string;
  repos: string[];
}

export function loadSourcesFile(sourcesPath?: string): string[] | null {
  const target = sourcesPath ?? DEFAULT_SOURCES_FILENAME;
  if (!existsSync(target)) return null;
  const raw = JSON.parse(readFileSync(target, "utf8")) as Partial<SkillSourcesFile>;
  if (!raw || !Array.isArray(raw.repos)) {
    throw new Error(`Invalid sources file at ${target}: expected { "repos": [...] }`);
  }
  return raw.repos.map((r) => String(r).trim()).filter(Boolean);
}

export function loadConfig(configPath?: string): SkillVerifyConfig | null {
  const target = configPath ?? DEFAULT_CONFIG_FILENAME;
  if (!existsSync(target)) return null;
  const raw = JSON.parse(readFileSync(target, "utf8")) as SkillVerifyConfig;
  if (!raw || !Array.isArray(raw.issuers)) {
    throw new Error(`Invalid config file at ${target}`);
  }
  return raw;
}

export function saveConfig(configPath: string, config: SkillVerifyConfig): void {
  mkdirSync(dirname(resolve(configPath)), { recursive: true });
  writeFileSync(configPath, `${JSON.stringify(config, null, 2)}\n`, "utf8");
}

export function toTrustedIssuers(config: SkillVerifyConfig): TrustedIssuer[] {
  return config.issuers
    .filter((i): i is typeof i & { schema: string } => Boolean(i.schema))
    .map((i) => ({
      name: i.name,
      credential: parseAddress(i.credential),
      schema: parseAddress(i.schema),
    }));
}

export function toTrustedRootIssuers(
  config: SkillVerifyConfig,
): TrustedRegistryRootIssuer[] {
  return config.issuers
    .filter((i): i is typeof i & { rootSchema: string } => Boolean(i.rootSchema))
    .map((i) => ({
      name: i.name,
      credential: parseAddress(i.credential),
      rootSchema: parseAddress(i.rootSchema),
    }));
}
