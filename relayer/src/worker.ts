/**
 * Zero-wallet GitHub OIDC -> Solana Attestation Service (SAS) Relayer
 *
 * Maintainers grant `permissions: id-token: write` in GitHub Actions (no wallet,
 * no SOL, no secrets). This worker:
 *   1. Verifies the GitHub OIDC JWT RS256 signature against GitHub's live JWKS.
 *   2. Extracts { repository, sha, ref } directly from the signed JWT claims.
 *   3. Fetches the exact skill files from GitHub at `repository@sha`, hashes them
 *      using sol-skill-verify:v1, and runs the static safety scanner.
 *   4. Submits the SAS createAttestation transaction using the relayer's funded
 *      authorized signer and returns { attestationPda, solscanUrl, badge }.
 */

import { createKeyPairSignerFromBytes, address } from "@solana/kit";
import { fetchGitHubSkill } from "../../src/github.js";
import { attestSkill, createClient } from "../../src/sas.js";
import {
  AttestorRole,
  readmeBadgeMarkdown,
  type SolanaCluster,
} from "../../src/schema.js";

export interface RelayerEnv {
  SOLANA_CLUSTER: SolanaCluster;
  SOLANA_RPC_URL?: string;
  /** JSON 64-byte Solana keypair secret (authorized signer on the SAS Credential) */
  RELAYER_KEYPAIR_JSON: string;
  SAS_CREDENTIAL_PDA: string;
  SAS_SCHEMA_PDA: string;
  /** Comma-separated allowed GitHub orgs or repos, e.g. "solana-foundation/*,0tx-labs/*" */
  ALLOWED_REPOS?: string;
  /** Expected OIDC audience (defaults to request origin) */
  OIDC_AUDIENCE?: string;
}

interface GitHubOidcClaims {
  iss: string;
  aud: string | string[];
  exp: number;
  nbf?: number;
  repository: string;
  sha: string;
  ref: string;
  workflow_ref?: string;
}

const GITHUB_ISSUER = "https://token.actions.githubusercontent.com";
const GITHUB_JWKS_URL = "https://token.actions.githubusercontent.com/.well-known/jwks";

function base64UrlToBytes(input: string): Uint8Array {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function verifyGitHubOidcJwt(
  jwt: string,
  expectedAudience: string,
): Promise<GitHubOidcClaims> {
  const parts = jwt.split(".");
  if (parts.length !== 3) throw new Error("Malformed JWT");
  const [headerB64, payloadB64, sigB64] = parts;

  const header = JSON.parse(new TextDecoder().decode(base64UrlToBytes(headerB64))) as {
    alg: string;
    kid: string;
  };
  if (header.alg !== "RS256" || !header.kid) {
    throw new Error(`Unsupported JWT alg/kid: ${header.alg}`);
  }

  const jwksRes = await fetch(GITHUB_JWKS_URL);
  if (!jwksRes.ok) throw new Error(`Failed to fetch GitHub JWKS (${jwksRes.status})`);
  const jwks = (await jwksRes.json()) as { keys: Array<JsonWebKey & { kid: string }> };
  const jwk = jwks.keys.find((k) => k.kid === header.kid);
  if (!jwk) throw new Error(`Unknown GitHub JWKS kid: ${header.kid}`);

  const cryptoKey = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"],
  );

  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const signature = base64UrlToBytes(sigB64);
  const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", cryptoKey, signature, signingInput);
  if (!valid) throw new Error("Invalid GitHub OIDC JWT signature");

  const claims = JSON.parse(new TextDecoder().decode(base64UrlToBytes(payloadB64))) as GitHubOidcClaims;
  const now = Math.floor(Date.now() / 1000);
  if (claims.iss !== GITHUB_ISSUER) throw new Error(`Invalid issuer: ${claims.iss}`);
  if (claims.exp <= now) throw new Error("OIDC token expired");
  if (claims.nbf && claims.nbf > now + 60) throw new Error("OIDC token not yet valid");

  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!audiences.includes(expectedAudience)) {
    throw new Error(`Invalid OIDC audience (expected ${expectedAudience})`);
  }
  if (!claims.repository || !claims.sha) {
    throw new Error("Missing repository or sha claim in OIDC JWT");
  }
  return claims;
}

function isRepoAllowed(repo: string, allowlist?: string): boolean {
  if (!allowlist || allowlist.trim() === "") return true;
  const patterns = allowlist.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  const target = repo.toLowerCase();
  return patterns.some((p) => {
    if (p.endsWith("/*")) return target.startsWith(p.slice(0, -1));
    return target === p;
  });
}

export async function handleAttestOidcRequest(
  request: Request,
  env: RelayerEnv,
): Promise<Response> {
  try {
    const auth = request.headers.get("Authorization") ?? "";
    const jwt = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    if (!jwt) {
      return Response.json({ error: "Missing Authorization: Bearer <oidc-jwt>" }, { status: 401 });
    }

    const expectedAud = env.OIDC_AUDIENCE ?? new URL(request.url).origin;
    const claims = await verifyGitHubOidcJwt(jwt, expectedAud);

    if (!isRepoAllowed(claims.repository, env.ALLOWED_REPOS)) {
      return Response.json(
        { error: `Repository ${claims.repository} is not in ALLOWED_REPOS` },
        { status: 403 },
      );
    }

    const body = (await request.json().catch(() => ({}))) as { skillPath?: string };
    const [owner, repoName] = claims.repository.split("/");
    const fetched = await fetchGitHubSkill({
      owner,
      repo: repoName,
      ref: claims.sha,
      path: body.skillPath && body.skillPath !== "." ? body.skillPath : undefined,
    });

    if (!fetched.scan.passed) {
      return Response.json(
        { error: "Static safety scan failed", findings: fetched.scan.findings },
        { status: 422 },
      );
    }

    const rawKey = JSON.parse(env.RELAYER_KEYPAIR_JSON) as number[];
    const signer = await createKeyPairSignerFromBytes(Uint8Array.from(rawKey));
    const cluster = env.SOLANA_CLUSTER ?? "devnet";
    const client = createClient(cluster, env.SOLANA_RPC_URL);

    const res = await attestSkill({
      client,
      signer,
      credential: address(env.SAS_CREDENTIAL_PDA),
      schema: address(env.SAS_SCHEMA_PDA),
      contentSha256Bytes: fetched.hash.contentSha256Bytes,
      payload: {
        repo: fetched.repo,
        skill_path: fetched.skillPath,
        commit_sha: fetched.commitSha,
        content_sha256: fetched.hash.contentSha256Hex,
        version: `${claims.ref}@${fetched.commitSha.slice(0, 8)}`,
        role: AttestorRole.OidcRelayer,
        risk_flags: fetched.scan.riskFlags,
      },
    });

    return Response.json({
      ...res,
      repo: fetched.repo,
      skillPath: fetched.skillPath,
      commitSha: fetched.commitSha,
      contentSha256: fetched.hash.contentSha256Hex,
      badge: readmeBadgeMarkdown(res.attestationPda, cluster),
    });
  } catch (err) {
    return Response.json(
      { error: err instanceof Error ? err.message : String(err) },
      { status: 400 },
    );
  }
}

export default {
  async fetch(request: Request, env: RelayerEnv): Promise<Response> {
    const url = new URL(request.url);
    if (request.method === "POST" && url.pathname === "/v1/attest-oidc") {
      return handleAttestOidcRequest(request, env);
    }
    if (request.method === "GET" && url.pathname === "/health") {
      return Response.json({ ok: true, cluster: env.SOLANA_CLUSTER ?? "devnet" });
    }
    return Response.json({ error: "Not found" }, { status: 404 });
  },
};
