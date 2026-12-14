# sol-skill-verify

[![Solana Mainnet Root PDA](https://img.shields.io/badge/Solana%20Mainnet%20Root%20PDA-BYNt..7a8V-14F195?logo=solana&logoColor=white)](https://solscan.io/account/BYNtrhMcEsszYGA8VqVzWNNYsv8rWYYDvGwbFaE7a8V)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Onchain cryptographic verification for Solana agent skill bundles (`SKILL.md` and `PAY.md`), built on the [Solana Attestation Service (SAS)](https://github.com/solana-foundation/solana-attestation-service).

## Overview

When coding agents and autonomous clients (Claude Code, Cursor, Codex, OpenClaw) fetch a `SKILL.md` or `PAY.md` bundle from GitHub or a public skill directory, they execute its instructions without cryptographic integrity verification, an independent root of trust outside GitHub, or a revocation mechanism.

`sol-skill-verify` provides a lightweight verification step before an agent loads any Solana skill:

- **No custom program required:** Anchors verification state using the Solana Foundation's deployed Solana Attestation Service (`22zoJMtdu4tQc2PzL74ZUT7FrwgB1Udec8DdW4yw4BdG`).
- **Single-PDA Merkle Root architecture:** Rolls all verified skill bundles into a deterministic, domain-separated SHA-256 Merkle tree anchored in one fixed-nonce SAS Attestation PDA (`SkillRegistryRootV1`). Onchain rent stays constant (`~0.003 SOL`) regardless of catalog size (150 to 1,000,000+ skills).
- **Read-only verification:** Verifying a skill requires no wallet, no signing, and no transaction—only one read-only RPC call (`getMultipleAccounts`) and one sharded proof file (`/proofs/<sha256>.json`, ~1 KB), verified locally in `< 1 ms`.
- **Ecosystem-wide coverage:** Tracks Solana `SKILL.md` and `PAY.md` repositories declared in [`sources.json`](sources.json) (`solana-foundation/solana-dev-skill`, `helius-labs/core-ai`, `sendaifun/skills`, `solana-foundation/pay-skills`, and any additional repositories).
- **`PAY.md` continuity and HTTP 402 `payTo` checks:** For `PAY.md` bundles, extracts `service_url` metadata, probes live HTTP 402 responses to pin Solana `payTo` payout addresses, flags disposable/dynamic-DNS hosts, and quarantines unapproved host or wallet changes.
- **Zero-wallet maintainer workflow:** Includes a composite GitHub Action ([`action/action.yml`](action/action.yml)) and Cloudflare Worker OIDC relayer ([`relayer/src/worker.ts`](relayer/src/worker.ts)) so maintainers can publish attestations via GitHub OIDC (`id-token: write`) without managing keys or SOL.

## Mainnet Deployment

The live mainnet snapshot anchors **150 Solana ecosystem skills** (`74 SKILL.md` + `76 PAY.md`) in a single SAS Attestation PDA:

| Component | Address / Link |
|---|---|
| **SAS Program ID** | [`22zoJMtdu4tQc2PzL74ZUT7FrwgB1Udec8DdW4yw4BdG`](https://solscan.io/account/22zoJMtdu4tQc2PzL74ZUT7FrwgB1Udec8DdW4yw4BdG) |
| **Issuer Credential PDA** | [`G6c5C3K8zYKf39JXNU5dzFJd3P3EfM3UEY6vi82X8WPv`](https://solscan.io/account/G6c5C3K8zYKf39JXNU5dzFJd3P3EfM3UEY6vi82X8WPv) |
| **Schema PDA (`SkillRegistryRootV1`)** | [`5BysqeaYrb4ZGGWE6STKDrkbCwGvEpgsEYAomy63uLLA`](https://solscan.io/account/5BysqeaYrb4ZGGWE6STKDrkbCwGvEpgsEYAomy63uLLA) |
| **1-PDA Merkle Root (Snapshot `#1`)** | [`BYNtrhMcEsszYGA8VqVzWNNYsv8rWYYDvGwbFaE7a8V`](https://solscan.io/account/BYNtrhMcEsszYGA8VqVzWNNYsv8rWYYDvGwbFaE7a8V) |
| **Publish Transaction** | [`5Kv19Z...euWt`](https://solscan.io/tx/5Kv19ZwqeU3kRgSJ4kEgdpaSz11A2JqJhHnhuwUu3tafkjSoEsU6foBGgZawN4dJg8S2cfVhVHexYTtpQC9peuWt) |
| **Verified Skill Table** | [`registry/snapshot/REGISTRY.md`](registry/snapshot/REGISTRY.md) |
| **Issuer Config** | [`sol-skill-verify.json`](sol-skill-verify.json) |

## Installation

### Agent Skill (Claude Code, Cursor, Codex, OpenClaw)

Install the bundled skill into your agent environment:

```bash
npx skills add 0sumTX/sol-skill-verify
```

Skill definition: [`skills/sol-skill-verify/SKILL.md`](skills/sol-skill-verify/SKILL.md)

### CLI (From Source)

Requires Node.js `>= 20`.

```bash
git clone https://github.com/0sumTX/sol-skill-verify.git
cd sol-skill-verify
npm install
npm run build
npm test
```

Optionally expose `sol-skill-verify` globally:

```bash
npm link
```

## Quick Start

### Verify a Solana skill against Mainnet (read-only, no wallet required)

```bash
# Verify a GitHub SKILL.md bundle against the live mainnet 1-PDA Root
node dist/cli.js verify solana-foundation/solana-dev-skill/skills/solana-dev \
  --config sol-skill-verify.json

# Verify a PAY.md provider bundle against the live mainnet 1-PDA Root
node dist/cli.js verify solana-foundation/pay-skills/providers/arkham/api \
  --config sol-skill-verify.json

# Verify a local skill directory before loading it into an agent
node dist/cli.js verify ./skills/my-skill --config sol-skill-verify.json
```

Exit code is `0` if verified and `1` if unverified, tampered, quarantined, or revoked.

### Hash and scan any skill locally

```bash
node dist/cli.js hash solana-foundation/solana-dev-skill/skills/solana-dev --manifest
node dist/cli.js hash ./skills/sol-skill-verify
```

### Build a local Merkle snapshot across `sources.json`

```bash
node dist/cli.js snapshot --dry-run --sources sources.json --out-dir registry/snapshot
```

## Running Your Own Issuer

Any organization (protocol team, security auditor, or curator) can operate an independent SAS Credential using the same `SkillRegistryRootV1` schema. Clients verify against any list of trusted issuers in `sol-skill-verify.json`.

### Onchain Account Cost Summary

Rent values follow Solana's rent-exemption formula `(128 + data_bytes) * 6,960 lamports` and are fully refundable when accounts are closed.

| Account | Approx. Size | Refundable Rent | Frequency |
|---|---|---|---|
| SAS `Credential` PDA | ~89 bytes | `~0.00151 SOL` | Once per issuer |
| SAS `Schema` PDA (`SkillRegistryRootV1`) | ~208 bytes | `~0.00234 SOL` | Once per issuer |
| SAS `Attestation` PDA (1-PDA Merkle Root) | ~302 bytes | `~0.00299 SOL` | Once (recycled on update) |
| **Total initial setup** | — | **`~0.00684 SOL`** | — |
| **Catalog update / revocation** | — | **`0.000005 SOL` base tx fee** | Per batch rotation |

### Initialize and Publish

```bash
# 1. Create SAS Credential and SkillRegistryRootV1 Schema on mainnet-beta
node dist/cli.js init \
  --name my-org-skill-verify \
  --keypair /path/to/issuer.keypair.json \
  --cluster mainnet-beta \
  --out sol-skill-verify.json

# 2. Snapshot tracked repos and anchor the 1-PDA Merkle Root onchain
node dist/cli.js snapshot \
  --keypair /path/to/issuer.keypair.json \
  --config sol-skill-verify.json \
  --sources sources.json \
  --out-dir registry/snapshot \
  --manifest-uri https://raw.githubusercontent.com/<owner>/<repo>/main/registry/snapshot
```

## Architecture & Specification

For the canonical manifest hash format (`sol-skill-verify:v1`), domain-separated SHA-256 Merkle tree layout (`sol-skill-verify:merkle:v1`), SAS Borsh schema fields, static scanner bitmask, and `PAY.md` continuity rules, see [`skills/sol-skill-verify/references/spec.md`](skills/sol-skill-verify/references/spec.md).

## License

MIT — see [`LICENSE`](LICENSE).
