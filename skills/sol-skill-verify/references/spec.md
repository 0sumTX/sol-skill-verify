# sol-skill-verify:v1 Specification

## 1. Canonical Skill Bundle Hash (`sol-skill-verify:v1`)

To produce identical digests across operating systems, local directories, single files, and GitHub Git Trees:

1. Collect all files in the skill bundle:
   - **Single file (`SKILL.md` or `PAY.md`):** One entry with `relativePath = basename(file)`.
   - **Directory:** Recursively collect files while excluding `.git`, `.github`, `node_modules`, `.DS_Store`, `Thumbs.db`, `skill-lock.json`, and `.sol-skill-verify.json`.
2. Normalize path separators to POSIX `/` and sort entries lexicographically by UTF-8 code unit.
3. Compute the lowercase hex `sha256(raw_bytes)` for each file and construct the UTF-8 manifest:
   ```text
   sol-skill-verify:v1
   <sha256_hex_1>  <relative_path_1>
   <sha256_hex_2>  <relative_path_2>
   ```
   (Terminated with a single trailing `\n`.)
4. Compute `content_sha256 = sha256(utf8_bytes(manifest))` (32 bytes).

## 2. Domain-Separated Merkle Tree (`sol-skill-verify:merkle:v1`)

- **Canonical leaf payload:**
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
- **Leaf hash (`0x00` domain prefix):** `sha256(0x00 || utf8(leaf_payload))`
- **Internal node (`0x01` domain prefix, sorted pair):** `sha256(0x01 || min(left, right) || max(left, right))`
- **Ordering and odd-node handling:** Leaves are sorted ascending by `leafHash` (making the root order-independent). Trailing odd nodes are promoted cleanly to the next layer without self-duplication, preventing duplicate-leaf malleability (CVE-2012-2459).
- **Sharded proofs:** Each leaf's `O(log₂ N)` proof is stored at `<manifest_uri>/proofs/<content_sha256>.json` (~1 KB).

## 3. SAS Program & 1-PDA Root Schema (`SkillRegistryRootV1`)

- **Program ID:** `22zoJMtdu4tQc2PzL74ZUT7FrwgB1Udec8DdW4yw4BdG` (Solana Attestation Service)
- **Schema Name:** `SkillRegistryRootV1` (version `1`)
- **Fixed Nonce:** `base58(sha256("sol-skill-verify:registry-root:v1"))`
- **Root PDA Seeds:** `["attestation", credential_pubkey, root_schema_pubkey, fixed_nonce_bytes]`
- **Rotation and Revocation:** Rotating the fixed Root PDA via `[closeAttestation, createAttestation]` recycles the `~0.00299 SOL` rent-exempt deposit (~302 bytes) and incurs only the base transaction fee (`0.000005 SOL`). Removing a leaf from the Merkle tree and rotating the root immediately invalidates all prior inclusion proofs for that leaf.

| Field | SAS Type ID | Borsh Type | Description |
|---|---|---|---|
| `merkle_root` | `13` | `Vec<u8>` | 32-byte SHA-256 Merkle root of all approved leaves |
| `skill_count` | `2` | `u32` | Count of verified skills in the snapshot |
| `snapshot_seq` | `3` | `u64` | Monotonically increasing snapshot sequence number |
| `manifest_uri` | `12` | `String` | Base URL serving `/proofs/<content_sha256>.json` |

## 4. Continuity Gate & Static Scanner Bitmask

- **Continuity Quarantine Gate:** When generating a snapshot against a previous baseline `registry.json`, any skill that changes its `PAY.md` `service_url` (or host), modifies its live HTTP 402 Solana `payTo` payout wallet, introduces a new `risk_flags` bit, or fails a high-severity static scan is **quarantined** (excluded from the new Merkle root).
- **Risk Bitmask (`risk_flags`, `u32`):**
  - `1 << 0` (`hidden-unicode-bidi`, High): Unicode bidi override or invisible zero-width characters
  - `1 << 1` (`pipe-remote-to-shell`, Medium): `curl` or `wget` piped directly into a shell (recorded in leaf metadata)
  - `1 << 2` (`base64-shell-exec`, High): `base64 -d` piped directly into shell execution
  - `1 << 3` (`keypair-exfil-path`, High): Sensitive keypair path paired with a network exfiltration primitive
  - `1 << 4` (`prompt-override-directive`, Medium): Prompt-override or seed-phrase exfiltration phrasing
  - `1 << 5` (`dynamic-dns-host`, Medium): Disposable or dynamic-DNS `service_url` host (e.g., `duckdns.org`, `ngrok`, `trycloudflare.com`)
  - `1 << 6` (`insecure-service-url`, High): Non-HTTPS, malformed, localhost, or raw-IP `service_url`
