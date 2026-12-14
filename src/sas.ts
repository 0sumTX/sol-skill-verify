import { readFileSync, writeFileSync, existsSync } from "node:fs";
import {
  type Address,
  type KeyPairSigner,
  type Instruction,
  address,
  appendTransactionMessageInstructions,
  createKeyPairSignerFromBytes,
  createSolanaRpc,
  createSolanaRpcSubscriptions,
  createTransactionMessage,
  generateKeyPairSigner,
  getSignatureFromTransaction,
  pipe,
  sendAndConfirmTransactionFactory,
  setTransactionMessageFeePayerSigner,
  setTransactionMessageLifetimeUsingBlockhash,
  signTransactionMessageWithSigners,
} from "@solana/kit";
import {
  SOLANA_ATTESTATION_SERVICE_PROGRAM_ADDRESS,
  deriveAttestationPda,
  deriveCredentialPda,
  deriveEventAuthorityAddress,
  deriveSchemaPda,
  deserializeAttestationData,
  fetchAllMaybeAttestation,
  fetchMaybeAttestation,
  fetchMaybeCredential,
  fetchMaybeSchema,
  getCloseAttestationInstruction,
  getCreateAttestationInstruction,
  getCreateCredentialInstruction,
  getCreateSchemaInstruction,
  serializeAttestationData,
} from "sas-lib";
import {
  type RegistryRootPayload,
  type SkillAttestationPayload,
  type SolanaCluster,
  type TrustedIssuer,
  type TrustedRegistryRootIssuer,
  REGISTRY_ROOT_NONCE_SEED,
  REGISTRY_ROOT_SCHEMA_DESCRIPTION,
  REGISTRY_ROOT_SCHEMA_FIELD_NAMES,
  REGISTRY_ROOT_SCHEMA_LAYOUT,
  REGISTRY_ROOT_SCHEMA_NAME,
  REGISTRY_ROOT_SCHEMA_VERSION,
  SKILL_SCHEMA_DESCRIPTION,
  SKILL_SCHEMA_FIELD_NAMES,
  SKILL_SCHEMA_LAYOUT,
  SKILL_SCHEMA_NAME,
  SKILL_SCHEMA_VERSION,
  buildLocalRegistryRootSchema,
  buildLocalSkillSchema,
  hashToNonceAddress,
  registryRootNonceAddress,
  solscanAccountUrl,
  solscanTxUrl,
} from "./schema.js";
import { type SkillProofRecord, verifySkillMerkleProof } from "./merkle.js";

export const DEFAULT_RPC_URLS: Record<SolanaCluster, string[]> = {
  "mainnet-beta": [
    "https://api.mainnet-beta.solana.com",
    "https://solana-rpc.publicnode.com",
  ],
  devnet: ["https://api.devnet.solana.com"],
};

export function resolveRpcUrl(cluster: SolanaCluster, explicitUrl?: string): string {
  if (explicitUrl) return explicitUrl;
  if (process.env.SOLANA_RPC_URL) return process.env.SOLANA_RPC_URL;
  return DEFAULT_RPC_URLS[cluster][0];
}

export function resolveWsUrl(rpcUrl: string): string {
  if (process.env.SOLANA_WS_URL) return process.env.SOLANA_WS_URL;
  if (rpcUrl.startsWith("https://")) return rpcUrl.replace("https://", "wss://");
  if (rpcUrl.startsWith("http://")) return rpcUrl.replace("http://", "ws://");
  return rpcUrl;
}

export function createClient(cluster: SolanaCluster, rpcUrl?: string) {
  const url = resolveRpcUrl(cluster, rpcUrl);
  const wsUrl = resolveWsUrl(url);
  return {
    cluster,
    rpcUrl: url,
    rpc: createSolanaRpc(url),
    rpcSubscriptions: createSolanaRpcSubscriptions(wsUrl),
  };
}

/**
 * Load a standard 64-byte Solana JSON keypair array from disk.
 * Only reads the explicit path passed by the caller.
 */
export async function loadKeypairFromFile(filePath: string): Promise<KeyPairSigner> {
  const raw = JSON.parse(readFileSync(filePath, "utf8")) as number[];
  if (!Array.isArray(raw) || raw.length !== 64) {
    throw new Error(`Invalid keypair file at ${filePath}: expected 64-byte JSON array`);
  }
  return createKeyPairSignerFromBytes(Uint8Array.from(raw));
}

/**
 * Create and persist a fresh Ed25519 keypair (64-byte Solana JSON format) at `filePath`.
 */
export async function createAndSaveKeypair(filePath: string): Promise<KeyPairSigner> {
  if (existsSync(filePath)) {
    return loadKeypairFromFile(filePath);
  }
  const cryptoKeyPair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", cryptoKeyPair.privateKey));
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", cryptoKeyPair.publicKey));
  // Ed25519 PKCS#8 ends with the 32-byte private seed; SPKI ends with the 32-byte public key.
  const secret32 = pkcs8.slice(pkcs8.length - 32);
  const public32 = spki.slice(spki.length - 32);
  const combined64 = new Uint8Array(64);
  combined64.set(secret32, 0);
  combined64.set(public32, 32);
  writeFileSync(filePath, JSON.stringify(Array.from(combined64)), { mode: 0o600 });
  return createKeyPairSignerFromBytes(combined64);
}

export async function generateEphemeralKeypair(): Promise<KeyPairSigner> {
  return generateKeyPairSigner();
}

async function sendInstructions(
  client: ReturnType<typeof createClient>,
  payer: KeyPairSigner,
  instructions: Instruction[],
): Promise<string> {
  const { value: latestBlockhash } = await client.rpc.getLatestBlockhash().send();
  const txMessage = pipe(
    createTransactionMessage({ version: 0 }),
    (m) => setTransactionMessageFeePayerSigner(payer, m),
    (m) => setTransactionMessageLifetimeUsingBlockhash(latestBlockhash, m),
    (m) => appendTransactionMessageInstructions(instructions, m),
  );
  const signedTx = await signTransactionMessageWithSigners(txMessage);

  const sendAndConfirm = sendAndConfirmTransactionFactory({
    rpc: client.rpc,
    rpcSubscriptions: client.rpcSubscriptions,
  });
  try {
    await sendAndConfirm(signedTx, { commitment: "confirmed" });
  } catch (err) {
    const ctx = (err as { context?: { logs?: string[] }; cause?: { context?: { logs?: string[] } } });
    const logs = ctx?.context?.logs ?? ctx?.cause?.context?.logs;
    if (logs?.length) {
      throw new Error(`${err instanceof Error ? err.message : String(err)}\nLogs:\n${logs.join("\n")}`);
    }
    throw err;
  }
  return getSignatureFromTransaction(signedTx);
}

export interface InitIssuerResult {
  credential: Address;
  schema: Address;
  credentialCreated: boolean;
  schemaCreated: boolean;
  credentialTx?: string;
  schemaTx?: string;
  credentialSolscan: string;
  schemaSolscan: string;
}

/**
 * Idempotently initialize a SAS Credential + SkillVerificationV1 Schema on-chain.
 */
export async function initIssuer(params: {
  client: ReturnType<typeof createClient>;
  authority: KeyPairSigner;
  credentialName: string;
  authorizedSigners?: Address[];
}): Promise<InitIssuerResult> {
  const { client, authority, credentialName } = params;
  const signers = params.authorizedSigners?.length
    ? params.authorizedSigners
    : [authority.address];

  const [credentialPda] = await deriveCredentialPda({
    authority: authority.address,
    name: credentialName,
  });

  const [schemaPda] = await deriveSchemaPda({
    credential: credentialPda,
    name: SKILL_SCHEMA_NAME,
    version: SKILL_SCHEMA_VERSION,
  });

  let credentialCreated = false;
  let credentialTx: string | undefined;
  const existingCred = await fetchMaybeCredential(client.rpc, credentialPda);
  if (!existingCred.exists) {
    const ix = getCreateCredentialInstruction({
      payer: authority,
      authority,
      credential: credentialPda,
      name: credentialName,
      signers,
    });
    credentialTx = await sendInstructions(client, authority, [ix]);
    credentialCreated = true;
  }

  let schemaCreated = false;
  let schemaTx: string | undefined;
  const existingSchema = await fetchMaybeSchema(client.rpc, schemaPda);
  if (!existingSchema.exists) {
    const ix = getCreateSchemaInstruction({
      payer: authority,
      authority,
      credential: credentialPda,
      schema: schemaPda,
      name: SKILL_SCHEMA_NAME,
      description: SKILL_SCHEMA_DESCRIPTION,
      layout: SKILL_SCHEMA_LAYOUT,
      fieldNames: [...SKILL_SCHEMA_FIELD_NAMES],
    });
    schemaTx = await sendInstructions(client, authority, [ix]);
    schemaCreated = true;
  }

  return {
    credential: credentialPda,
    schema: schemaPda,
    credentialCreated,
    schemaCreated,
    credentialTx,
    schemaTx,
    credentialSolscan: solscanAccountUrl(credentialPda, client.cluster),
    schemaSolscan: solscanAccountUrl(schemaPda, client.cluster),
  };
}

export interface AttestSkillResult {
  attestationPda: Address;
  nonce: Address;
  alreadyExisted: boolean;
  signature?: string;
  solscanUrl: string;
  txSolscanUrl?: string;
}

/**
 * Create a real SAS Attestation PDA binding content_sha256 (as nonce) to repo + commit_sha.
 */
export async function attestSkill(params: {
  client: ReturnType<typeof createClient>;
  signer: KeyPairSigner;
  credential: Address;
  schema: Address;
  contentSha256Bytes: Uint8Array;
  payload: SkillAttestationPayload;
  /** Unix timestamp (seconds), or 0 for non-expiring */
  expiry?: bigint;
}): Promise<AttestSkillResult> {
  const { client, signer, credential, schema, contentSha256Bytes, payload } = params;
  const nonce = hashToNonceAddress(contentSha256Bytes);
  const [attestationPda] = await deriveAttestationPda({
    credential,
    schema,
    nonce,
  });

  const existing = await fetchMaybeAttestation(client.rpc, attestationPda);
  if (existing.exists) {
    return {
      attestationPda,
      nonce,
      alreadyExisted: true,
      solscanUrl: solscanAccountUrl(attestationPda, client.cluster),
    };
  }

  const localSchema = buildLocalSkillSchema(credential);
  const serializedData = serializeAttestationData(
    localSchema,
    payload as unknown as Record<string, unknown>,
  );

  // Default: non-expiring (0n). SAS accepts 0 for no expiry.
  const expiry = params.expiry ?? 0n;

  const ix = getCreateAttestationInstruction({
    payer: signer,
    authority: signer,
    credential,
    schema,
    attestation: attestationPda,
    nonce,
    data: serializedData,
    expiry,
  });

  const signature = await sendInstructions(client, signer, [ix]);
  return {
    attestationPda,
    nonce,
    alreadyExisted: false,
    signature,
    solscanUrl: solscanAccountUrl(attestationPda, client.cluster),
    txSolscanUrl: solscanTxUrl(signature, client.cluster),
  };
}

export interface RevokeSkillResult {
  attestationPda: Address;
  revoked: boolean;
  signature?: string;
  txSolscanUrl?: string;
}

/**
 * Close a SAS Attestation PDA on-chain (revoking trust & reclaiming rent).
 */
export async function revokeSkill(params: {
  client: ReturnType<typeof createClient>;
  signer: KeyPairSigner;
  credential: Address;
  attestationPda: Address;
}): Promise<RevokeSkillResult> {
  const { client, signer, credential, attestationPda } = params;
  const existing = await fetchMaybeAttestation(client.rpc, attestationPda);
  if (!existing.exists) {
    return { attestationPda, revoked: false };
  }

  const eventAuthority = await deriveEventAuthorityAddress();
  const ix = getCloseAttestationInstruction({
    payer: signer,
    authority: signer,
    credential,
    attestation: attestationPda,
    eventAuthority,
  });

  const signature = await sendInstructions(client, signer, [ix]);
  return {
    attestationPda,
    revoked: true,
    signature,
    txSolscanUrl: solscanTxUrl(signature, client.cluster),
  };
}

export interface VerifiedAttestationMatch {
  issuerName: string;
  credential: Address;
  schema: Address;
  attestationPda: Address;
  signer: Address;
  expiry: bigint;
  payload: SkillAttestationPayload;
  solscanUrl: string;
}

export interface VerificationReport {
  verified: boolean;
  cluster: SolanaCluster;
  rpcUrl: string;
  rpcLatencyMs: number;
  contentSha256Hex: string;
  nonce: Address;
  checkedPdas: Array<{ issuerName: string; pda: Address }>;
  matches: VerifiedAttestationMatch[];
  errors: string[];
}

/**
 * Read-only on-chain verification (ZERO transactions, ZERO wallet, single batched RPC call).
 */
export async function verifySkillOnChain(params: {
  client: ReturnType<typeof createClient>;
  contentSha256Bytes: Uint8Array;
  contentSha256Hex: string;
  trustedIssuers: TrustedIssuer[];
  expectedRepo?: string;
  expectedCommitSha?: string;
}): Promise<VerificationReport> {
  const {
    client,
    contentSha256Bytes,
    contentSha256Hex,
    trustedIssuers,
    expectedRepo,
    expectedCommitSha,
  } = params;

  if (trustedIssuers.length === 0) {
    throw new Error("At least one trusted issuer (credential + schema) is required to verify.");
  }

  const nonce = hashToNonceAddress(contentSha256Bytes);
  const derived = await Promise.all(
    trustedIssuers.map(async (issuer) => {
      const [pda] = await deriveAttestationPda({
        credential: issuer.credential,
        schema: issuer.schema,
        nonce,
      });
      return { issuer, pda };
    }),
  );

  const startedAt = performance.now();
  const accounts = await fetchAllMaybeAttestation(
    client.rpc,
    derived.map((d) => d.pda),
  );
  const rpcLatencyMs = Math.round(performance.now() - startedAt);

  const nowSec = BigInt(Math.floor(Date.now() / 1000));
  const matches: VerifiedAttestationMatch[] = [];
  const errors: string[] = [];

  for (let i = 0; i < accounts.length; i++) {
    const maybeAcc = accounts[i];
    const { issuer, pda } = derived[i];
    if (!maybeAcc.exists) continue;

    if (maybeAcc.programAddress !== SOLANA_ATTESTATION_SERVICE_PROGRAM_ADDRESS) {
      errors.push(`${issuer.name}: PDA ${pda} not owned by SAS program`);
      continue;
    }

    const att = maybeAcc.data;
    if (att.credential !== issuer.credential || att.schema !== issuer.schema) {
      errors.push(`${issuer.name}: credential/schema mismatch on PDA ${pda}`);
      continue;
    }
    if (att.nonce !== nonce) {
      errors.push(`${issuer.name}: nonce mismatch on PDA ${pda}`);
      continue;
    }
    if (att.expiry !== 0n && att.expiry <= nowSec) {
      errors.push(`${issuer.name}: attestation expired at ${att.expiry.toString()}`);
      continue;
    }

    let payload: SkillAttestationPayload;
    try {
      const localSchema = buildLocalSkillSchema(issuer.credential);
      payload = deserializeAttestationData<SkillAttestationPayload>(
        localSchema,
        new Uint8Array(att.data),
      );
    } catch (err) {
      errors.push(`${issuer.name}: failed to deserialize payload (${String(err)})`);
      continue;
    }

    if (payload.content_sha256.toLowerCase() !== contentSha256Hex.toLowerCase()) {
      errors.push(`${issuer.name}: payload content_sha256 mismatch`);
      continue;
    }
    if (expectedRepo && payload.repo.toLowerCase() !== expectedRepo.toLowerCase()) {
      errors.push(`${issuer.name}: repo mismatch (expected ${expectedRepo}, got ${payload.repo})`);
      continue;
    }
    if (
      expectedCommitSha &&
      payload.commit_sha.toLowerCase() !== expectedCommitSha.toLowerCase()
    ) {
      errors.push(
        `${issuer.name}: commit_sha mismatch (expected ${expectedCommitSha}, got ${payload.commit_sha})`,
      );
      continue;
    }

    matches.push({
      issuerName: issuer.name,
      credential: issuer.credential,
      schema: issuer.schema,
      attestationPda: pda,
      signer: att.signer,
      expiry: att.expiry,
      payload,
      solscanUrl: solscanAccountUrl(pda, client.cluster),
    });
  }

  return {
    verified: matches.length > 0,
    cluster: client.cluster,
    rpcUrl: client.rpcUrl,
    rpcLatencyMs,
    contentSha256Hex,
    nonce,
    checkedPdas: derived.map((d) => ({ issuerName: d.issuer.name, pda: d.pda })),
    matches,
    errors,
  };
}

export async function deriveSkillPdaAddress(params: {
  credential: Address;
  schema: Address;
  contentSha256Bytes: Uint8Array;
}): Promise<{ pda: Address; nonce: Address }> {
  const nonce = hashToNonceAddress(params.contentSha256Bytes);
  const [pda] = await deriveAttestationPda({
    credential: params.credential,
    schema: params.schema,
    nonce,
  });
  return { pda, nonce };
}

export function parseAddress(input: string): Address {
  return address(input.trim());
}

// ============================================================================
// 1-PDA Merkle-Root SAS Snapshot Mode (~0.0022 SOL total for 77..1,000,000 skills)
// ============================================================================

export interface InitRegistryRootResult {
  credential: Address;
  rootSchema: Address;
  rootPda: Address;
  credentialCreated: boolean;
  rootSchemaCreated: boolean;
  credentialTx?: string;
  rootSchemaTx?: string;
  credentialSolscan: string;
  rootSchemaSolscan: string;
  rootPdaSolscan: string;
}

export async function deriveRegistryRootPda(params: {
  credential: Address;
  rootSchema: Address;
  nonceSeed?: string;
}): Promise<{ rootPda: Address; nonce: Address }> {
  const nonce = registryRootNonceAddress(params.nonceSeed ?? REGISTRY_ROOT_NONCE_SEED);
  const [rootPda] = await deriveAttestationPda({
    credential: params.credential,
    schema: params.rootSchema,
    nonce,
  });
  return { rootPda, nonce };
}

/**
 * Idempotently initialize a SAS Credential + SkillRegistryRootV1 Schema (~0.004 SOL once).
 */
export async function initRegistryRootIssuer(params: {
  client: ReturnType<typeof createClient>;
  authority: KeyPairSigner;
  credentialName: string;
  authorizedSigners?: Address[];
  nonceSeed?: string;
}): Promise<InitRegistryRootResult> {
  const { client, authority, credentialName } = params;
  const signers = params.authorizedSigners?.length
    ? params.authorizedSigners
    : [authority.address];

  const [credentialPda] = await deriveCredentialPda({
    authority: authority.address,
    name: credentialName,
  });

  const [rootSchemaPda] = await deriveSchemaPda({
    credential: credentialPda,
    name: REGISTRY_ROOT_SCHEMA_NAME,
    version: REGISTRY_ROOT_SCHEMA_VERSION,
  });

  let credentialCreated = false;
  let credentialTx: string | undefined;
  const existingCred = await fetchMaybeCredential(client.rpc, credentialPda);
  if (!existingCred.exists) {
    const ix = getCreateCredentialInstruction({
      payer: authority,
      authority,
      credential: credentialPda,
      name: credentialName,
      signers,
    });
    credentialTx = await sendInstructions(client, authority, [ix]);
    credentialCreated = true;
  }

  let rootSchemaCreated = false;
  let rootSchemaTx: string | undefined;
  const existingSchema = await fetchMaybeSchema(client.rpc, rootSchemaPda);
  if (!existingSchema.exists) {
    const ix = getCreateSchemaInstruction({
      payer: authority,
      authority,
      credential: credentialPda,
      schema: rootSchemaPda,
      name: REGISTRY_ROOT_SCHEMA_NAME,
      description: REGISTRY_ROOT_SCHEMA_DESCRIPTION,
      layout: REGISTRY_ROOT_SCHEMA_LAYOUT,
      fieldNames: [...REGISTRY_ROOT_SCHEMA_FIELD_NAMES],
    });
    rootSchemaTx = await sendInstructions(client, authority, [ix]);
    rootSchemaCreated = true;
  }

  const { rootPda } = await deriveRegistryRootPda({
    credential: credentialPda,
    rootSchema: rootSchemaPda,
    nonceSeed: params.nonceSeed,
  });

  return {
    credential: credentialPda,
    rootSchema: rootSchemaPda,
    rootPda,
    credentialCreated,
    rootSchemaCreated,
    credentialTx,
    rootSchemaTx,
    credentialSolscan: solscanAccountUrl(credentialPda, client.cluster),
    rootSchemaSolscan: solscanAccountUrl(rootSchemaPda, client.cluster),
    rootPdaSolscan: solscanAccountUrl(rootPda, client.cluster),
  };
}

export interface PublishRegistryRootResult {
  rootPda: Address;
  merkleRootHex: string;
  skillCount: number;
  snapshotSeq: bigint;
  manifestUri: string;
  rotated: boolean;
  atomicRotation: boolean;
  alreadyCurrent: boolean;
  signature?: string;
  solscanUrl: string;
  txSolscanUrl?: string;
}

/**
 * Publish or atomically rotate the single fixed-nonce Merkle-Root SAS PDA.
 * Recycles the exact same ~0.0022 SOL rent on updates/revocations.
 */
export async function publishRegistryRoot(params: {
  client: ReturnType<typeof createClient>;
  signer: KeyPairSigner;
  credential: Address;
  rootSchema: Address;
  merkleRootBytes: Uint8Array;
  skillCount: number;
  manifestUri: string;
  nonceSeed?: string;
  expiry?: bigint;
}): Promise<PublishRegistryRootResult> {
  const { client, signer, credential, rootSchema, merkleRootBytes, skillCount, manifestUri } = params;
  if (merkleRootBytes.byteLength !== 32) {
    throw new Error(`Expected 32-byte Merkle root, got ${merkleRootBytes.byteLength}`);
  }
  const merkleRootHex = Buffer.from(merkleRootBytes).toString("hex");
  const { rootPda, nonce } = await deriveRegistryRootPda({
    credential,
    rootSchema,
    nonceSeed: params.nonceSeed,
  });

  const localSchema = buildLocalRegistryRootSchema(credential);
  const existing = await fetchMaybeAttestation(client.rpc, rootPda);

  let nextSeq = 1n;
  if (existing.exists) {
    try {
      const prev = deserializeAttestationData<RegistryRootPayload>(
        localSchema,
        new Uint8Array(existing.data.data),
      );
      const prevRootHex = Buffer.from(prev.merkle_root).toString("hex");
      if (
        prevRootHex === merkleRootHex &&
        prev.skill_count === skillCount &&
        prev.manifest_uri === manifestUri
      ) {
        return {
          rootPda,
          merkleRootHex,
          skillCount,
          snapshotSeq: BigInt(prev.snapshot_seq),
          manifestUri,
          rotated: false,
          atomicRotation: false,
          alreadyCurrent: true,
          solscanUrl: solscanAccountUrl(rootPda, client.cluster),
        };
      }
      nextSeq = BigInt(prev.snapshot_seq) + 1n;
    } catch {
      nextSeq = 1n;
    }
  }

  const payload: RegistryRootPayload = {
    merkle_root: Array.from(merkleRootBytes),
    skill_count: skillCount,
    snapshot_seq: nextSeq,
    manifest_uri: manifestUri,
  };
  const serializedData = serializeAttestationData(
    localSchema,
    payload as unknown as Record<string, unknown>,
  );

  const createIx = getCreateAttestationInstruction({
    payer: signer,
    authority: signer,
    credential,
    schema: rootSchema,
    attestation: rootPda,
    nonce,
    data: serializedData,
    expiry: params.expiry ?? 0n,
  });

  let signature: string;
  let rotated = false;
  let atomicRotation = false;

  if (!existing.exists) {
    signature = await sendInstructions(client, signer, [createIx]);
  } else {
    rotated = true;
    const eventAuthority = await deriveEventAuthorityAddress();
    const closeIx = getCloseAttestationInstruction({
      payer: signer,
      authority: signer,
      credential,
      attestation: rootPda,
      eventAuthority,
    });
    try {
      // Attempt 1 atomic transaction [closeAttestation, createAttestation] (zero downtime!)
      signature = await sendInstructions(client, signer, [closeIx, createIx]);
      atomicRotation = true;
    } catch {
      // Fallback: 2 sequential txs recycling the exact same rent
      await sendInstructions(client, signer, [closeIx]);
      signature = await sendInstructions(client, signer, [createIx]);
      atomicRotation = false;
    }
  }

  return {
    rootPda,
    merkleRootHex,
    skillCount,
    snapshotSeq: nextSeq,
    manifestUri,
    rotated,
    atomicRotation,
    alreadyCurrent: false,
    signature,
    solscanUrl: solscanAccountUrl(rootPda, client.cluster),
    txSolscanUrl: solscanTxUrl(signature, client.cluster),
  };
}

export interface SnapshotVerificationMatch {
  issuerName: string;
  credential: Address;
  rootSchema: Address;
  rootPda: Address;
  signer: Address;
  merkleRootHex: string;
  skillCount: number;
  snapshotSeq: bigint;
  manifestUri: string;
  proofRecord: SkillProofRecord;
  solscanUrl: string;
}

export interface SnapshotVerificationReport {
  verified: boolean;
  cluster: SolanaCluster;
  rpcUrl: string;
  rpcLatencyMs: number;
  proofFetchMs: number;
  contentSha256Hex: string;
  matches: SnapshotVerificationMatch[];
  errors: string[];
}

async function fetchShardedProof(
  manifestUri: string,
  contentSha256Hex: string,
): Promise<SkillProofRecord | null> {
  const base = manifestUri.replace(/\/+$/, "");
  const url = `${base}/proofs/${contentSha256Hex.toLowerCase()}.json`;
  const res = await fetch(url, {
    headers: { "User-Agent": "sol-skill-verify/0.1.0" },
  });
  if (res.status === 404) return null;
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching proof ${url}`);
  }
  return (await res.json()) as SkillProofRecord;
}

/**
 * Verify a skill against one or more issuers' 1-PDA Merkle Roots on Solana.
 *
 * - 1 batched `getMultipleAccounts` RPC call (~30ms, zero tx, zero wallet)
 * - Loads either a local `proofRecord` or fetches `<manifest_uri>/proofs/<sha256>.json` (~1KB)
 * - Verifies O(log2 N) Merkle inclusion against the live on-chain `merkle_root`
 */
export async function verifySkillAgainstSnapshot(params: {
  client: ReturnType<typeof createClient>;
  contentSha256Hex: string;
  trustedRootIssuers: TrustedRegistryRootIssuer[];
  /** Optional local proof record (skips HTTP fetch when provided) */
  localProof?: SkillProofRecord;
  /** Optional local directory containing proofs/<sha256>.json */
  localProofsDir?: string;
  expectedRepo?: string;
  expectedCommitSha?: string;
}): Promise<SnapshotVerificationReport> {
  const {
    client,
    contentSha256Hex,
    trustedRootIssuers,
    localProof,
    localProofsDir,
    expectedRepo,
    expectedCommitSha,
  } = params;

  if (trustedRootIssuers.length === 0) {
    throw new Error("At least one trusted root issuer (credential + rootSchema) is required.");
  }

  const derived = await Promise.all(
    trustedRootIssuers.map(async (issuer) => {
      const { rootPda, nonce } = await deriveRegistryRootPda({
        credential: issuer.credential,
        rootSchema: issuer.rootSchema,
        nonceSeed: issuer.nonceSeed,
      });
      return { issuer, rootPda, nonce };
    }),
  );

  const rpcStart = performance.now();
  const accounts = await fetchAllMaybeAttestation(
    client.rpc,
    derived.map((d) => d.rootPda),
  );
  const rpcLatencyMs = Math.round(performance.now() - rpcStart);

  const nowSec = BigInt(Math.floor(Date.now() / 1000));
  const matches: SnapshotVerificationMatch[] = [];
  const errors: string[] = [];
  let proofFetchMs = 0;

  for (let i = 0; i < accounts.length; i++) {
    const maybeAcc = accounts[i];
    const { issuer, rootPda, nonce } = derived[i];
    if (!maybeAcc.exists) {
      errors.push(`${issuer.name}: root PDA ${rootPda} does not exist on ${client.cluster}`);
      continue;
    }
    if (maybeAcc.programAddress !== SOLANA_ATTESTATION_SERVICE_PROGRAM_ADDRESS) {
      errors.push(`${issuer.name}: root PDA ${rootPda} not owned by SAS program`);
      continue;
    }
    const att = maybeAcc.data;
    if (
      att.credential !== issuer.credential ||
      att.schema !== issuer.rootSchema ||
      att.nonce !== nonce
    ) {
      errors.push(`${issuer.name}: root PDA header mismatch`);
      continue;
    }
    if (att.expiry !== 0n && att.expiry <= nowSec) {
      errors.push(`${issuer.name}: root snapshot expired at ${att.expiry.toString()}`);
      continue;
    }

    let rootPayload: RegistryRootPayload;
    try {
      const localSchema = buildLocalRegistryRootSchema(issuer.credential);
      rootPayload = deserializeAttestationData<RegistryRootPayload>(
        localSchema,
        new Uint8Array(att.data),
      );
    } catch (err) {
      errors.push(`${issuer.name}: failed to decode root payload (${String(err)})`);
      continue;
    }

    const onChainRootHex = Buffer.from(rootPayload.merkle_root).toString("hex");

    // Resolve the ~1KB Merkle proof for this exact content_sha256
    let proofRecord: SkillProofRecord | null = localProof ?? null;
    const proofStart = performance.now();
    if (!proofRecord && localProofsDir) {
      const localPath = `${localProofsDir.replace(/\/+$/, "")}/${contentSha256Hex.toLowerCase()}.json`;
      if (existsSync(localPath)) {
        proofRecord = JSON.parse(readFileSync(localPath, "utf8")) as SkillProofRecord;
      }
    }
    if (!proofRecord && rootPayload.manifest_uri) {
      try {
        proofRecord = await fetchShardedProof(rootPayload.manifest_uri, contentSha256Hex);
      } catch (err) {
        errors.push(`${issuer.name}: failed to fetch sharded proof (${String(err)})`);
        continue;
      }
    }
    proofFetchMs += Math.round(performance.now() - proofStart);

    if (!proofRecord) {
      errors.push(`${issuer.name}: no Merkle proof found for sha256=${contentSha256Hex.slice(0, 12)}...`);
      continue;
    }

    if (proofRecord.leaf.content_sha256.toLowerCase() !== contentSha256Hex.toLowerCase()) {
      errors.push(`${issuer.name}: proof leaf content_sha256 mismatch`);
      continue;
    }
    if (expectedRepo && proofRecord.leaf.repo.toLowerCase() !== expectedRepo.toLowerCase()) {
      errors.push(`${issuer.name}: repo mismatch (expected ${expectedRepo}, got ${proofRecord.leaf.repo})`);
      continue;
    }
    if (
      expectedCommitSha &&
      proofRecord.leaf.commit_sha.toLowerCase() !== expectedCommitSha.toLowerCase()
    ) {
      errors.push(`${issuer.name}: commit_sha mismatch`);
      continue;
    }

    const validProof = verifySkillMerkleProof(
      proofRecord.leaf,
      proofRecord.proof,
      onChainRootHex,
    );
    if (!validProof) {
      errors.push(
        `${issuer.name}: Merkle proof invalid against on-chain root ${onChainRootHex.slice(0, 12)}... (tampered or revoked)`,
      );
      continue;
    }

    matches.push({
      issuerName: issuer.name,
      credential: issuer.credential,
      rootSchema: issuer.rootSchema,
      rootPda,
      signer: att.signer,
      merkleRootHex: onChainRootHex,
      skillCount: rootPayload.skill_count,
      snapshotSeq: BigInt(rootPayload.snapshot_seq),
      manifestUri: rootPayload.manifest_uri,
      proofRecord,
      solscanUrl: solscanAccountUrl(rootPda, client.cluster),
    });
  }

  return {
    verified: matches.length > 0,
    cluster: client.cluster,
    rpcUrl: client.rpcUrl,
    rpcLatencyMs,
    proofFetchMs,
    contentSha256Hex,
    matches,
    errors,
  };
}
