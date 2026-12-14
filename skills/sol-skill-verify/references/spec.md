# sol-skill-verify:v1 Specification

## 1. Canonical Skill Bundle Hash (`sol-skill-verify:v1`)

1. Collect all files in the skill bundle:
   - Single file (`SKILL.md` / `PAY.md`): one entry with `relativePath = basename(file)`.
   - Directory: recursively collect files, ignoring `.git`, `.github`, `node_modules`, `.DS_Store`, `Thumbs.db`, `skill-lock.json`, `.sol-skill-verify.json`.
2. Normalize path separators to POSIX `/` and sort entries lexicographically by UTF-8 code unit.
3. Compute lowercase hex `sha256(raw_bytes)` for each file and build:
   ```text
   sol-skill-verify:v1
   <sha256_hex_1>  <relative_path_1>
   <sha256_hex_2>  <relative_path_2>
   ```
   (Terminated with `\n`.)
4. `content_sha256 = sha256(utf8_bytes(manifest))` (32 bytes).

## 2. Domain-Separated Merkle Tree (`sol-skill-verify:merkle:v1`)

- **Leaf canonical payload:**
  ```text
  sol-skill-verify:leaf:v1
  <repo>
  <skill_path>
  <commit_sha>
  <content_sha256>
  <service_url>
  <pay_to>
  <risk_flags>
  ```
- **Leaf hash:** `sha256(0x00 || utf8(leaf_payload))`
- **Internal node:** `sha256(0x01 || min(left, right) || max(left, right))`
- **Sorting & odd nodes:** Leaves are sorted ascending by `leafHash`; trailing odd nodes are promoted cleanly (preventing CVE-2012-2459 duplicate-leaf malleability).
- **Sharded proofs:** Each leaf's `O(log₂ N)` proof is published at `<manifest_uri>/proofs/<content_sha256>.json` (~1 KB).

## 3. SAS Program & 1-PDA Root Schema (`SkillRegistryRootV1`)

- **Program ID:** `22zoJMtdu4tQc2PzL74ZUT7FrwgB1Udec8DdW4yw4BdG` (Solana Attestation Service)
- **Schema Name:** `SkillRegistryRootV1` (version `1`)
- **Fixed Nonce:** `base58(sha256("sol-skill-verify:registry-root:v1"))`
- **Root PDA seeds:** `["attestation", credential_pubkey, root_schema_pubkey, fixed_nonce_bytes]`
- **Rotation / Revocation:** `[closeAttestation, createAttestation]` on the fixed Root PDA recycles the `~0.003 SOL` (`0.00299 SOL` for ~302 bytes) rent deposit; actual burned cost is `0.000005 SOL` (~$0.0007) per full catalog update.

| Field | SAS Type ID | Borsh Type | Description |
|---|---|---|---|
| `merkle_root` | `13` | `Vec<u8>` | 32-byte SHA-256 Merkle root of all approved leaves |
| `skill_count` | `2` | `u32` | Number of verified skills in the snapshot |
| `snapshot_seq` | `3` | `u64` | Monotonic snapshot sequence number |
| `manifest_uri` | `12` | `String` | Base URL hosting `/proofs/<content_sha256>.json` |

## 4. `PAY.md` Continuity & Static Scanner Rules

- **Continuity Quarantine Gate:** When rebuilding a snapshot against a previous baseline `registry.json`, any skill that changes its `PAY.md` `service_url` (especially host), swaps its live HTTP 402 Solana `payTo` payout wallet, introduces a new `risk_flags` bit, or fails a high-severity scan is **quarantined** (excluded from the new Merkle root).
- **Scanner & Domain Risk Bitmask (`risk_flags`):**
  - `1 << 0` (`hidden-unicode-bidi`, High): Bidi override or invisible zero-width characters
  - `1 << 1` (`pipe-remote-to-shell`, Medium): `curl`/`wget` piped to shell (recorded on-chain)
  - `1 << 2` (`base64-shell-exec`, High): `base64 -d` piped to shell
  - `1 << 3` (`keypair-exfil-path`, High): Keypair path paired with network exfil primitive
  - `1 << 4` (`prompt-override-directive`, Medium): Prompt-override / seed-exfiltration phrasing
  - `1 << 5` (`dynamic-dns-host`, Medium): Disposable/dynamic-DNS `service_url` host (e.g. `duckdns.org`, `ngrok`, `trycloudflare.com`)
  - `1 << 6` (`insecure-service-url`, High): Non-HTTPS, malformed, localhost, or raw-IP `service_url`
