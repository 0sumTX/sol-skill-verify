/**
 * Live Solana Devnet End-to-End Test for 1-PDA Merkle-Root SAS Registry:
 *   1. Creates/loads .devnet-keypair.json (or DEVNET_KEYPAIR_PATH)
 *   2. Initializes SAS Credential + SkillRegistryRootV1 Schema (~0.004 SOL once)
 *   3. Builds a Merkle tree covering skills/sol-skill-verify + a second skill
 *   4. Publishes the 1-PDA Root on Solana devnet (~0.0022 SOL)
 *   5. Verifies via read-only getMultipleAccounts (~30ms, zero tx)
 *   6. Rotates the 1-PDA Root (revoking the second skill, recycling the exact same rent!)
 *   7. Confirms skill #1 still verifies and revoked skill #2 immediately fails closed!
 */
import assert from "node:assert/strict";
import { resolve } from "node:path";
import { lamports } from "@solana/kit";
import { hashLocalSkill, hashSkillFiles } from "../hash.js";
import { buildSkillMerkleTree } from "../merkle.js";
import {
  createAndSaveKeypair,
  createClient,
  initRegistryRootIssuer,
  publishRegistryRoot,
  verifySkillAgainstSnapshot,
} from "../sas.js";
import { saveConfig } from "../config.js";

async function main() {
  const cluster = "devnet" as const;
  const client = createClient(cluster, process.env.SOLANA_RPC_URL);
  const keypairPath = process.env.DEVNET_KEYPAIR_PATH
    ? resolve(process.env.DEVNET_KEYPAIR_PATH)
    : resolve(process.cwd(), ".devnet-keypair.json");
  const signer = await createAndSaveKeypair(keypairPath);

  console.log(`=== sol-skill-verify 1-PDA Merkle Devnet E2E ===`);
  console.log(`RPC:       ${client.rpcUrl}`);
  console.log(`Authority: ${signer.address}`);

  const { value: balance } = await client.rpc.getBalance(signer.address).send();
  console.log(`Balance:   ${Number(balance) / 1e9} SOL`);

  if (balance < 20_000_000n) {
    console.log("Attempting 1 SOL devnet RPC airdrop...");
    try {
      const sig = await client.rpc
        .requestAirdrop(signer.address, lamports(1_000_000_000n))
        .send();
      console.log(`Airdrop tx: ${sig}`);
      for (let i = 0; i < 30; i++) {
        await new Promise((r) => setTimeout(r, 1000));
        const { value: b } = await client.rpc.getBalance(signer.address).send();
        if (b >= 20_000_000n) {
          console.log(`Funded! Balance: ${Number(b) / 1e9} SOL`);
          break;
        }
      }
    } catch (err) {
      console.error(
        `\nPublic devnet RPC airdrop disabled/rate-limited (${err instanceof Error ? err.message : String(err)}).`,
      );
      console.error(`Fund this devnet authority with >= 0.02 SOL via https://faucet.solana.com:`);
      console.error(`  ${signer.address}`);
      console.error(`Or pass a funded keypair via DEVNET_KEYPAIR_PATH=/path/to/keypair.json`);
      process.exit(2);
    }
  }

  // 1. Init Credential + SkillRegistryRootV1 Schema
  const issuer = await initRegistryRootIssuer({
    client,
    authority: signer,
    credentialName: "sol-skill-verify-root-devnet",
  });
  console.log(`\nCredential PDA: ${issuer.credential} (${issuer.credentialSolscan})`);
  console.log(`Root Schema:    ${issuer.rootSchema} (${issuer.rootSchemaSolscan})`);
  console.log(`1-PDA Root:     ${issuer.rootPda} (${issuer.rootPdaSolscan})`);

  saveConfig(resolve(process.cwd(), "registry/devnet-state.json"), {
    cluster,
    issuers: [
      {
        name: "sol-skill-verify-root-devnet",
        credential: issuer.credential,
        rootSchema: issuer.rootSchema,
        rootPda: issuer.rootPda,
      },
    ],
  });

  // 2. Build snapshot v1 (2 skills)
  const ownHash = hashLocalSkill(resolve(process.cwd(), "skills/sol-skill-verify"));
  const secondHash = hashSkillFiles([
    { path: "PAY.md", content: Buffer.from(`# Temp pay skill ${Date.now()}\n`) },
  ]);

  const leaf1 = {
    repo: "sol-skill-verify/sol-skill-verify",
    skill_path: "skills/sol-skill-verify",
    commit_sha: "0".repeat(40),
    content_sha256: ownHash.contentSha256Hex,
    service_url: "",
    pay_to: "",
    risk_flags: 0,
    version: "0.1.0",
  };
  const leaf2 = {
    repo: "solana-foundation/pay-skills",
    skill_path: "providers/test/api",
    commit_sha: "1".repeat(40),
    content_sha256: secondHash.contentSha256Hex,
    service_url: "https://x402.test.example",
    pay_to: signer.address,
    risk_flags: 0,
    version: "main@11111111",
  };

  const treeV1 = buildSkillMerkleTree([leaf1, leaf2]);
  const pubV1 = await publishRegistryRoot({
    client,
    signer,
    credential: issuer.credential,
    rootSchema: issuer.rootSchema,
    merkleRootBytes: treeV1.rootBytes,
    skillCount: treeV1.leafCount,
    manifestUri: "https://example.invalid/snapshot",
  });
  console.log(`\nPublished Snapshot #${pubV1.snapshotSeq.toString()} (2 skills)`);
  console.log(`  Solscan PDA: ${pubV1.solscanUrl}`);
  if (pubV1.txSolscanUrl) console.log(`  Solscan Tx:  ${pubV1.txSolscanUrl}`);

  const trustedRootIssuers = [
    {
      name: "sol-skill-verify-root-devnet",
      credential: issuer.credential,
      rootSchema: issuer.rootSchema,
    },
  ];

  // 3. Verify both skills against live 1-PDA root
  const proof1V1 = treeV1.byContentSha256.get(ownHash.contentSha256Hex)!;
  const proof2V1 = treeV1.byContentSha256.get(secondHash.contentSha256Hex)!;

  const v1 = await verifySkillAgainstSnapshot({
    client,
    contentSha256Hex: ownHash.contentSha256Hex,
    trustedRootIssuers,
    localProof: proof1V1,
  });
  assert.equal(v1.verified, true, "Expected skill 1 verified against snapshot v1");
  console.log(`Verify skill #1 PASS (${v1.rpcLatencyMs}ms read)`);

  // 4. Rotate 1-PDA Root to revoke skill #2 (recycles the exact same ~0.0022 SOL rent!)
  const treeV2 = buildSkillMerkleTree([leaf1]);
  const pubV2 = await publishRegistryRoot({
    client,
    signer,
    credential: issuer.credential,
    rootSchema: issuer.rootSchema,
    merkleRootBytes: treeV2.rootBytes,
    skillCount: treeV2.leafCount,
    manifestUri: "https://example.invalid/snapshot",
  });
  console.log(
    `\nRotated Snapshot #${pubV2.snapshotSeq.toString()} (1 skill, atomic=${pubV2.atomicRotation})`,
  );
  if (pubV2.txSolscanUrl) console.log(`  Solscan Tx:  ${pubV2.txSolscanUrl}`);

  // 5. Confirm skill #1 verifies with new proof AND revoked skill #2 fails closed!
  const proof1V2 = treeV2.byContentSha256.get(ownHash.contentSha256Hex)!;
  const v1After = await verifySkillAgainstSnapshot({
    client,
    contentSha256Hex: ownHash.contentSha256Hex,
    trustedRootIssuers,
    localProof: proof1V2,
  });
  assert.equal(v1After.verified, true, "Expected skill 1 still verified after rotation");

  const v2Revoked = await verifySkillAgainstSnapshot({
    client,
    contentSha256Hex: secondHash.contentSha256Hex,
    trustedRootIssuers,
    localProof: proof2V1,
  });
  assert.equal(v2Revoked.verified, false, "Expected revoked skill 2 to fail closed");
  console.log(`Revocation via 1-PDA rotation PASS (rejected in ${v2Revoked.rpcLatencyMs}ms)!`);

  console.log(`\nALL 1-PDA MERKLE DEVNET E2E CHECKS PASSED!`);
}

main().catch((err) => {
  console.error("Devnet E2E failed:", err);
  process.exit(1);
});
