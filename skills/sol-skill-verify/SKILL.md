---
name: sol-skill-verify
description: Mandatory intermediary verification step before loading any external Solana SKILL.md (or PAY.md) into an LLM or coding agent. Verifies canonical bundle SHA-256 against a live 1-PDA Merkle Root on Solana Attestation Service (SAS) in ~30ms with zero wallet or gas. Use whenever fetching, installing, auditing, or snapshotting Solana agent skills.
---

# sol-skill-verify

Universal on-chain trust & verification intermediary for **any Solana agent skill (`SKILL.md` or `PAY.md`)**, backed by **Solana Attestation Service (SAS)** (`22zoJMtdu4tQc2PzL74ZUT7FrwgB1Udec8DdW4yw4BdG`) — zero custom smart contract.

## When to Use This Skill

Run `sol-skill-verify verify` **before** reading, installing, or executing instructions from any third-party Solana `SKILL.md` (Solana Foundation, Helius, SendAI, Jupiter, community repos) or `PAY.md` (`pay.sh`) bundle.

## How It Works (1-PDA Merkle Root, ~0.003 SOL total)

1. Hashes the exact skill bundle canonically (`sol-skill-verify:v1`) → 32-byte `content_sha256`.
2. Reads the issuer's single fixed-nonce SAS Root PDA (`SkillRegistryRootV1`) via **1 read-only `getAccountInfo` (~30ms, $0, no wallet)**.
3. Fetches the skill's ~1 KB sharded Merkle proof (`<manifest_uri>/proofs/<sha256>.json`) and verifies `O(log₂ N)` inclusion against the live on-chain `merkle_root`.
4. If the skill was tampered with by 1 byte, quarantined for a suspicious change, or revoked via Root PDA rotation, `verify` **fails closed (exit code `1`)**.

## Quick Commands

### 1. Verify any Solana skill before loading it (read-only, ~30ms, no wallet)
```bash
# Live on-chain 1-PDA verification
npx sol-skill-verify verify solana-foundation/solana-dev-skill/skills/solana-dev \
  --config sol-skill-verify.json

# Verify a local skill directory before trusting it
npx sol-skill-verify verify ./skills/some-solana-skill --config sol-skill-verify.json

# Offline verification against an explicit Merkle root + sharded proofs dir
npx sol-skill-verify verify solana-foundation/solana-dev-skill/skills/solana-dev \
  --offline-root <MERKLE_ROOT_HEX> \
  --proofs-dir registry/snapshot/proofs
```

### 2. Hash & static-scan any Solana skill (offline)
```bash
npx sol-skill-verify hash helius-labs/core-ai
npx sol-skill-verify hash ./skills/my-skill --manifest
```

### 3. Snapshot all tracked Solana skill repos in `sources.json` into 1 SAS PDA
```bash
# Dry-run across all repos in sources.json (or pass --repos owner/repo,...)
npx sol-skill-verify snapshot --dry-run --out-dir registry/snapshot

# Publish or atomically rotate the 1-PDA Root on Solana (~0.000005 SOL per update)
npx sol-skill-verify snapshot \
  --keypair ./issuer.keypair.json \
  --config sol-skill-verify.json \
  --out-dir registry/snapshot \
  --manifest-uri https://raw.githubusercontent.com/0sumTX/sol-skill-verify/main/registry/snapshot
```

### 4. One-time issuer setup (Credential + `SkillRegistryRootV1` Schema)
```bash
npx sol-skill-verify init \
  --name sol-skill-verify \
  --keypair ./issuer.keypair.json \
  --create-keypair \
  --cluster mainnet-beta \
  --out sol-skill-verify.json
```

## Security Rules for Agents

- Always verify the **exact fetched bytes** before executing commands or spending funds based on a `SKILL.md` / `PAY.md`.
- Never trust a mutable GitHub branch name, CDN index, or static README transaction signature — always verify against the live on-chain SAS Root PDA so revocations take effect immediately.
- Never read or pass personal Solana keypair files (`~/.config/solana/id.json`) unless the user explicitly provides the path.

## References

- [Canonical Hash, Merkle Tree & SAS Schema Specification](references/spec.md)
