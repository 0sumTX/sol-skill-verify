---
name: sol-skill-verify
description: Verify Solana SKILL.md and PAY.md agent skill bundles onchain before loading or executing them. Uses canonical SHA-256 hashing and O(log N) Merkle proofs anchored in a single Solana Attestation Service (SAS) PDA on Solana Mainnet. Use whenever fetching, installing, auditing, or snapshotting Solana agent skills.
---

# sol-skill-verify

Onchain verification workflow for Solana agent skill bundles (`SKILL.md` and `PAY.md`), backed by the **Solana Attestation Service (SAS)** (`22zoJMtdu4tQc2PzL74ZUT7FrwgB1Udec8DdW4yw4BdG`).

## When to Use

Run `sol-skill-verify verify` as an intermediary check **before** loading, installing, or following instructions from any external Solana `SKILL.md` or `PAY.md` bundle.

## Prerequisites

- Node.js `>= 20`
- CLI built from source (`npm install && npm run build`) and run via `node dist/cli.js` (or linked globally via `npm link` as `sol-skill-verify`).

## Live Mainnet Reference Configuration

The default mainnet issuer configuration is committed in `sol-skill-verify.json`:

| Field | Mainnet Address |
|---|---|
| SAS Program | `22zoJMtdu4tQc2PzL74ZUT7FrwgB1Udec8DdW4yw4BdG` |
| Credential PDA | `G6c5C3K8zYKf39JXNU5dzFJd3P3EfM3UEY6vi82X8WPv` |
| Schema PDA (`SkillRegistryRootV1`) | `5BysqeaYrb4ZGGWE6STKDrkbCwGvEpgsEYAomy63uLLA` |
| 1-PDA Merkle Root | `BYNtrhMcEsszYGA8VqVzWNNYsv8rWYYDvGwbFaE7a8V` |

## Verification Flow

1. Hash the exact local or GitHub skill bundle using the canonical `sol-skill-verify:v1` manifest format to produce a 32-byte `content_sha256` digest.
2. Fetch the issuer's fixed-nonce SAS Root PDA (`SkillRegistryRootV1`) via one read-only `getMultipleAccounts` RPC call (no wallet, no signing, no transaction fee).
3. Fetch the sharded Merkle proof (`<manifest_uri>/proofs/<content_sha256>.json`, ~1 KB) and verify `O(log₂ N)` inclusion locally against the onchain `merkle_root`.
4. Fail closed (exit code `1`) if the bundle does not match, has been tampered with, was quarantined for a continuity violation, or was revoked via Root PDA rotation.

## Command Reference

### 1. Verify a skill onchain (read-only)

```bash
# Verify a GitHub SKILL.md bundle against Solana Mainnet
sol-skill-verify verify solana-foundation/solana-dev-skill/skills/solana-dev \
  --config sol-skill-verify.json

# Verify a local skill directory before loading it
sol-skill-verify verify ./skills/some-solana-skill --config sol-skill-verify.json

# Verify offline against an explicit Merkle root and local proofs directory
sol-skill-verify verify solana-foundation/solana-dev-skill/skills/solana-dev \
  --offline-root <MERKLE_ROOT_HEX> \
  --proofs-dir registry/snapshot/proofs
```

### 2. Hash and static-scan a skill locally

```bash
sol-skill-verify hash helius-labs/core-ai
sol-skill-verify hash ./skills/my-skill --manifest
```

### 3. Build or publish a 1-PDA Merkle snapshot

```bash
# Dry-run across all repositories in sources.json (or pass --repos owner/repo,...)
sol-skill-verify snapshot --dry-run --sources sources.json --out-dir registry/snapshot

# Publish or rotate the fixed-nonce 1-PDA Root onchain (base tx fee: 0.000005 SOL)
sol-skill-verify snapshot \
  --keypair /path/to/issuer.keypair.json \
  --config sol-skill-verify.json \
  --sources sources.json \
  --out-dir registry/snapshot \
  --manifest-uri https://raw.githubusercontent.com/0sumTX/sol-skill-verify/main/registry/snapshot
```

### 4. Initialize a new SAS issuer (one-time)

```bash
sol-skill-verify init \
  --name my-issuer \
  --keypair /path/to/issuer.keypair.json \
  --create-keypair \
  --cluster mainnet-beta \
  --out sol-skill-verify.json
```

## Security Requirements

- Verify the **exact bytes** being loaded rather than trusting a mutable branch name, release tag, or offchain JSON index.
- Verify against the live onchain SAS Root PDA rather than a historical transaction signature so revocations take effect immediately.
- Do not read or pass personal keypair files (such as `~/.config/solana/id.json`) unless explicitly provided by the user.

## References

- [Canonical Hash, Merkle Tree, and SAS Schema Specification](references/spec.md)
