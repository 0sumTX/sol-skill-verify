import {
  type Address,
  getAddressDecoder,
  getAddressEncoder,
} from "@solana/kit";
import type { Schema } from "sas-lib";
import { sha256Bytes } from "./hash.js";

export type SolanaCluster = "mainnet-beta" | "devnet";

export const SKILL_SCHEMA_NAME = "SkillVerificationV1";
export const SKILL_SCHEMA_VERSION = 1;
export const SKILL_SCHEMA_DESCRIPTION =
  "On-chain provenance and SHA-256 verification for SKILL.md and PAY.md bundles";

export const REGISTRY_ROOT_SCHEMA_NAME = "SkillRegistryRootV1";
export const REGISTRY_ROOT_SCHEMA_VERSION = 1;
export const REGISTRY_ROOT_SCHEMA_DESCRIPTION =
  "1-PDA Merkle root anchoring a full catalog of verified SKILL.md and PAY.md bundles";
export const REGISTRY_ROOT_NONCE_SEED = "sol-skill-verify:registry-root:v1";

/**
 * SAS compact layout for SkillRegistryRootV1:
 *   13 = Vec<u8> (32-byte SHA-256 Merkle root)
 *    2 = u32     (skill_count)
 *    3 = u64     (snapshot_seq)
 *   12 = String  (manifest_uri base URL hosting /proofs/<sha256>.json)
 */
export const REGISTRY_ROOT_SCHEMA_LAYOUT = new Uint8Array([13, 2, 3, 12]);
export const REGISTRY_ROOT_SCHEMA_FIELD_NAMES = [
  "merkle_root",
  "skill_count",
  "snapshot_seq",
  "manifest_uri",
] as const;

export interface RegistryRootPayload {
  merkle_root: number[];
  skill_count: number;
  snapshot_seq: bigint;
  manifest_uri: string;
}

export interface TrustedRegistryRootIssuer {
  name: string;
  credential: Address;
  rootSchema: Address;
  /** Optional custom nonce seed (defaults to REGISTRY_ROOT_NONCE_SEED) */
  nonceSeed?: string;
}

/**
 * SAS compact layout type IDs (see sas-lib/src/utils.ts):
 *   12 = String
 *    0 = u8
 *    2 = u32
 */
export const SKILL_SCHEMA_LAYOUT = new Uint8Array([12, 12, 12, 12, 12, 0, 2]);

export const SKILL_SCHEMA_FIELD_NAMES = [
  "repo",
  "skill_path",
  "commit_sha",
  "content_sha256",
  "version",
  "role",
  "risk_flags",
] as const;

export enum AttestorRole {
  Publisher = 0,
  Curator = 1,
  Auditor = 2,
  OidcRelayer = 3,
}

export function roleLabel(role: number): string {
  switch (role) {
    case AttestorRole.Publisher:
      return "publisher";
    case AttestorRole.Curator:
      return "curator";
    case AttestorRole.Auditor:
      return "auditor";
    case AttestorRole.OidcRelayer:
      return "oidc-relayer";
    default:
      return `unknown(${role})`;
  }
}

export interface SkillAttestationPayload {
  repo: string;
  skill_path: string;
  commit_sha: string;
  content_sha256: string;
  version: string;
  role: number;
  risk_flags: number;
}

export interface TrustedIssuer {
  name: string;
  credential: Address;
  schema: Address;
}

/**
 * Encode a 32-byte SHA-256 digest as a base58 Solana Address to use as the
 * deterministic SAS attestation `nonce`.
 */
export function hashToNonceAddress(sha256Bytes: Uint8Array): Address {
  if (sha256Bytes.byteLength !== 32) {
    throw new Error(`Expected 32-byte SHA-256 digest, got ${sha256Bytes.byteLength} bytes`);
  }
  return getAddressDecoder().decode(sha256Bytes);
}

export function hexHashToNonceAddress(sha256Hex: string): Address {
  const clean = sha256Hex.trim().toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error(`Expected 64-char hex SHA-256 digest, got "${sha256Hex}"`);
  }
  return hashToNonceAddress(Uint8Array.from(Buffer.from(clean, "hex")));
}

export function nonceAddressToHex(nonce: Address): string {
  const bytes = getAddressEncoder().encode(nonce);
  return Buffer.from(bytes).toString("hex");
}

function encodeFieldNames(names: readonly string[]): Uint8Array {
  const textEncoder = new TextEncoder();
  const encodedFieldNames: Uint8Array[] = [];
  for (const name of names) {
    const bytes = textEncoder.encode(name);
    const lenBuf = new Uint8Array(4);
    new DataView(lenBuf.buffer).setUint32(0, bytes.byteLength, true);
    encodedFieldNames.push(lenBuf, bytes);
  }
  const totalLen = encodedFieldNames.reduce((acc, b) => acc + b.byteLength, 0);
  const fieldNames = new Uint8Array(totalLen);
  let offset = 0;
  for (const chunk of encodedFieldNames) {
    fieldNames.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return fieldNames;
}

/**
 * Fixed deterministic nonce Address for an issuer's canonical 1-PDA registry root.
 */
export function registryRootNonceAddress(seed = REGISTRY_ROOT_NONCE_SEED): Address {
  return hashToNonceAddress(sha256Bytes(seed));
}

/**
 * Build an in-memory Schema struct matching SkillVerificationV1 so clients can
 * serialize/deserialize attestation payloads without an extra RPC round-trip.
 */
export function buildLocalSkillSchema(credential: Address): Schema {
  const textEncoder = new TextEncoder();
  return {
    discriminator: 1,
    credential,
    name: textEncoder.encode(SKILL_SCHEMA_NAME),
    description: textEncoder.encode(SKILL_SCHEMA_DESCRIPTION),
    layout: SKILL_SCHEMA_LAYOUT,
    fieldNames: encodeFieldNames(SKILL_SCHEMA_FIELD_NAMES),
    isPaused: false,
    version: SKILL_SCHEMA_VERSION,
  };
}

/**
 * Build an in-memory Schema struct matching SkillRegistryRootV1 (1-PDA Merkle root).
 */
export function buildLocalRegistryRootSchema(credential: Address): Schema {
  const textEncoder = new TextEncoder();
  return {
    discriminator: 1,
    credential,
    name: textEncoder.encode(REGISTRY_ROOT_SCHEMA_NAME),
    description: textEncoder.encode(REGISTRY_ROOT_SCHEMA_DESCRIPTION),
    layout: REGISTRY_ROOT_SCHEMA_LAYOUT,
    fieldNames: encodeFieldNames(REGISTRY_ROOT_SCHEMA_FIELD_NAMES),
    isPaused: false,
    version: REGISTRY_ROOT_SCHEMA_VERSION,
  };
}

export function solscanAccountUrl(address: string, cluster: SolanaCluster): string {
  const suffix = cluster === "devnet" ? "?cluster=devnet" : "";
  return `https://solscan.io/account/${address}${suffix}`;
}

export function solscanTxUrl(signature: string, cluster: SolanaCluster): string {
  const suffix = cluster === "devnet" ? "?cluster=devnet" : "";
  return `https://solscan.io/tx/${signature}${suffix}`;
}

export function readmeBadgeMarkdown(
  pda: string,
  cluster: SolanaCluster,
  label = "Solana Verified Skill",
): string {
  const encodedLabel = encodeURIComponent(label);
  const shortPda = `${pda.slice(0, 4)}..${pda.slice(-4)}`;
  const color = cluster === "mainnet-beta" ? "14F195" : "9945FF";
  const badgeImg = `https://img.shields.io/badge/${encodedLabel}-${encodeURIComponent(shortPda)}-${color}?logo=solana&logoColor=white`;
  return `[![${label}](${badgeImg})](${solscanAccountUrl(pda, cluster)})`;
}
