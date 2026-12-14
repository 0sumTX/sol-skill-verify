import { createHash } from "node:crypto";

export const MERKLE_LEAF_SPEC = "sol-skill-verify:leaf:v1";

export interface SkillRegistryLeaf {
  repo: string;
  skill_path: string;
  commit_sha: string;
  content_sha256: string;
  /** Extracted PAY.md service_url (empty string for non-PAY.md skills) */
  service_url: string;
  /** Live HTTP 402 Solana payTo wallet address(es), comma-separated (empty if not probed/non-402) */
  pay_to: string;
  /** Static safety scanner + domain risk bitmask (0 = clean) */
  risk_flags: number;
  version: string;
}

export interface SkillProofRecord {
  spec: typeof MERKLE_LEAF_SPEC;
  root: string;
  leafHash: string;
  leaf: SkillRegistryLeaf;
  /** Sorted-pair sibling hashes (hex, bottom-up, O(log2 N) entries) */
  proof: string[];
}

export interface SkillMerkleTree {
  rootHex: string;
  rootBytes: Uint8Array;
  leafCount: number;
  records: SkillProofRecord[];
  byContentSha256: Map<string, SkillProofRecord>;
}

const LEAF_DOMAIN = Uint8Array.from([0x00]);
const NODE_DOMAIN = Uint8Array.from([0x01]);

function sha256Concat(...parts: Uint8Array[]): Uint8Array {
  const h = createHash("sha256");
  for (const part of parts) h.update(part);
  return new Uint8Array(h.digest());
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

function hashNodePair(a: Uint8Array, b: Uint8Array): Uint8Array {
  return compareBytes(a, b) <= 0
    ? sha256Concat(NODE_DOMAIN, a, b)
    : sha256Concat(NODE_DOMAIN, b, a);
}

/**
 * Canonical domain-separated SHA-256 leaf hash.
 * Uses 0x00 leaf prefix to prevent second-preimage attacks against internal nodes.
 */
export function hashRegistryLeaf(leaf: SkillRegistryLeaf): {
  bytes: Uint8Array;
  hex: string;
} {
  const canonical = [
    MERKLE_LEAF_SPEC,
    leaf.repo.trim(),
    leaf.skill_path.trim(),
    leaf.commit_sha.trim().toLowerCase(),
    leaf.content_sha256.trim().toLowerCase(),
    leaf.service_url.trim(),
    (leaf.pay_to ?? "").trim(),
    String(leaf.risk_flags),
  ].join("\n");

  const bytes = sha256Concat(LEAF_DOMAIN, Buffer.from(canonical, "utf8"));
  return { bytes, hex: Buffer.from(bytes).toString("hex") };
}

/**
 * Build a deterministic, order-independent binary SHA-256 Merkle tree.
 * - Leaves are sorted by leaf hash.
 * - Internal nodes use 0x01 domain prefix + sorted sibling pairs.
 * - Odd trailing nodes are promoted cleanly (no duplicate-leaf malleability).
 */
export function buildSkillMerkleTree(leaves: SkillRegistryLeaf[]): SkillMerkleTree {
  if (leaves.length === 0) {
    throw new Error("Cannot build a Merkle tree with 0 skills.");
  }

  const hashedLeaves = leaves.map((leaf) => {
    const { bytes, hex } = hashRegistryLeaf(leaf);
    return { leaf, bytes, hex };
  });

  // Sort deterministically by leafHash bytes so root is independent of input order
  hashedLeaves.sort((a, b) => compareBytes(a.bytes, b.bytes));

  // Deduplicate identical leaf hashes
  const uniqueLeaves: typeof hashedLeaves = [];
  for (const item of hashedLeaves) {
    if (uniqueLeaves.length === 0 || uniqueLeaves[uniqueLeaves.length - 1].hex !== item.hex) {
      uniqueLeaves.push(item);
    }
  }

  const layers: Uint8Array[][] = [uniqueLeaves.map((l) => l.bytes)];

  while (layers[layers.length - 1].length > 1) {
    const prev = layers[layers.length - 1];
    const next: Uint8Array[] = [];
    for (let i = 0; i < prev.length; i += 2) {
      if (i + 1 < prev.length) {
        next.push(hashNodePair(prev[i], prev[i + 1]));
      } else {
        // Promote odd node cleanly
        next.push(prev[i]);
      }
    }
    layers.push(next);
  }

  const rootBytes = layers[layers.length - 1][0];
  const rootHex = Buffer.from(rootBytes).toString("hex");

  const records: SkillProofRecord[] = [];
  const byContentSha256 = new Map<string, SkillProofRecord>();

  for (let leafIdx = 0; leafIdx < uniqueLeaves.length; leafIdx++) {
    const proof: string[] = [];
    let idx = leafIdx;
    for (let level = 0; level < layers.length - 1; level++) {
      const layer = layers[level];
      const siblingIdx = idx % 2 === 0 ? idx + 1 : idx - 1;
      if (siblingIdx < layer.length) {
        proof.push(Buffer.from(layer[siblingIdx]).toString("hex"));
      }
      idx = Math.floor(idx / 2);
    }

    const record: SkillProofRecord = {
      spec: MERKLE_LEAF_SPEC,
      root: rootHex,
      leafHash: uniqueLeaves[leafIdx].hex,
      leaf: uniqueLeaves[leafIdx].leaf,
      proof,
    };
    records.push(record);
    byContentSha256.set(record.leaf.content_sha256.toLowerCase(), record);
  }

  return {
    rootHex,
    rootBytes,
    leafCount: uniqueLeaves.length,
    records,
    byContentSha256,
  };
}

/**
 * Verify a Merkle inclusion proof in O(log2 N) SHA-256 operations.
 */
export function verifySkillMerkleProof(
  leaf: SkillRegistryLeaf,
  proofHex: string[],
  expectedRootHex: string,
): boolean {
  let current = hashRegistryLeaf(leaf).bytes;
  for (const siblingHex of proofHex) {
    const clean = siblingHex.trim().toLowerCase().replace(/^0x/, "");
    if (!/^[0-9a-f]{64}$/.test(clean)) return false;
    const sibling = Uint8Array.from(Buffer.from(clean, "hex"));
    current = hashNodePair(current, sibling);
  }
  const computedRoot = Buffer.from(current).toString("hex");
  return computedRoot === expectedRootHex.trim().toLowerCase().replace(/^0x/, "");
}
