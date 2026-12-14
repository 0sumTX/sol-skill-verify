# sol-skill-verify

[![Solana Verified Skills (150 Live on Mainnet)](https://img.shields.io/badge/Solana%20Mainnet%20Root%20PDA-BYNt..7a8V-14F195?logo=solana&logoColor=white)](https://solscan.io/account/BYNtrhMcEsszYGA8VqVzWNNYsv8rWYYDvGwbFaE7a8V)

**The on-chain verification step for anyone building on Solana with an LLM fetching `SKILL.md` (or `PAY.md`) skills — powered by Solana Attestation Service (SAS).**

### Live on Solana Mainnet
- **1-PDA Merkle Root (150 skills anchored):** [`BYNtrhMcEsszYGA8VqVzWNNYsv8rWYYDvGwbFaE7a8V`](https://solscan.io/account/BYNtrhMcEsszYGA8VqVzWNNYsv8rWYYDvGwbFaE7a8V)
- **SAS Credential:** [`G6c5C3K8zYKf39JXNU5dzFJd3P3EfM3UEY6vi82X8WPv`](https://solscan.io/account/G6c5C3K8zYKf39JXNU5dzFJd3P3EfM3UEY6vi82X8WPv)
- **SAS Schema (`SkillRegistryRootV1`):** [`5BysqeaYrb4ZGGWE6STKDrkbCwGvEpgsEYAomy63uLLA`](https://solscan.io/account/5BysqeaYrb4ZGGWE6STKDrkbCwGvEpgsEYAomy63uLLA)
- **Live Registry Table:** [`registry/snapshot/REGISTRY.md`](registry/snapshot/REGISTRY.md)

### Why this exists
When an AI coding agent (Claude Code, Cursor, Codex, OpenClaw) fetches a Solana `SKILL.md` from GitHub or a skill collection like `skills.sh` / `pay.sh`, it executes those instructions and scripts with **zero cryptographic verification** — no tamper-proof hash check, no separate root of trust from GitHub, and no kill-switch if a repo or maintainer account gets compromised.

`sol-skill-verify` sits as a lightweight **~30ms, $0, zero-wallet intermediary verification step** before an agent loads any Solana skill:

- **Works for any Solana skill (`sources.json`):** Indexes `SKILL.md` bundles across the Solana ecosystem (`solana-foundation/solana-dev-skill`, `helius-labs/core-ai`, `sendaifun/skills`, `solana-foundation/pay-skills`, or any repo you add to [`sources.json`](sources.json)).
- **1-PDA Merkle-Root SAS Registry (`~0.003 SOL` total):** Zero custom smart contract (uses audited SAS `22zoJ...`). Covers 150 or 1,000,000 skills in **1 single SAS PDA** (~302 bytes, `0.00299 SOL` refundable rent); updates and revocations recycle rent and burn **`0.000005 SOL`** (~$0.0007).
- **O(log₂ N) read-only verification (~30ms, $0, no wallet):** Reads 1 Root PDA via `getAccountInfo` + 1 sharded ~1 KB proof file (`/proofs/<sha256>.json`).
- **Automatic `PAY.md` / `pay.sh` Watchdog enrichment:** When a skill is a `PAY.md` provider, also pins its `service_url` + live HTTP 402 Solana `payTo` payout wallet and quarantines unapproved domain/wallet swaps or dynamic-DNS hosts.
- **Zero-wallet GitHub OIDC Relayer (`action/` + `relayer/`):** Maintainers can opt in with 4 lines of GitHub Actions (`id-token: write`) — no wallet, no SOL, no secrets.

## Quick Start

```bash
npm install
npm run build
npm test

# Snapshot all Solana ecosystem repos listed in sources.json (dry-run)
node dist/cli.js snapshot --dry-run --out-dir registry/snapshot

# Verify any Solana skill (GitHub or local directory) before letting an LLM load it
node dist/cli.js verify solana-foundation/solana-dev-skill/skills/solana-dev \
  --offline-root $(jq -r .merkleRoot registry/snapshot/registry.json) \
  --proofs-dir registry/snapshot/proofs
```

## Live On-Chain Setup (~0.007 SOL once on mainnet, $0 on devnet)

```bash
# 1. Create SAS Credential + SkillRegistryRootV1 Schema (~0.0039 SOL)
node dist/cli.js init --name sol-skill-verify --keypair ./issuer.keypair.json --create-keypair --cluster mainnet-beta

# 2. Anchor ALL skills in sources.json into 1 single SAS PDA (~0.003 SOL)
node dist/cli.js snapshot \
  --keypair ./issuer.keypair.json \
  --config sol-skill-verify.json \
  --out-dir registry/snapshot \
  --manifest-uri https://raw.githubusercontent.com/0sumTX/sol-skill-verify/main/registry/snapshot

# 3. Verify live on-chain (~30ms, zero tx, zero wallet)
node dist/cli.js verify solana-foundation/solana-dev-skill/skills/solana-dev --config sol-skill-verify.json
```

## Reproducible Agent Skill

Drop [`skills/sol-skill-verify/SKILL.md`](skills/sol-skill-verify/SKILL.md) into your LLM/coding agent so it runs `sol-skill-verify verify` as a mandatory check before loading any external Solana skill.
