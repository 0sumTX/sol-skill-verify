import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { basename, join, posix, relative, sep } from "node:path";

export const HASH_SPEC_VERSION = "sol-skill-verify:v1";

export const DEFAULT_IGNORED_NAMES = new Set([
  ".git",
  ".github",
  "node_modules",
  ".DS_Store",
  "Thumbs.db",
  "skill-lock.json",
  ".sol-skill-verify.json",
]);

export interface SkillFileEntry {
  /** Relative POSIX path inside the skill bundle */
  path: string;
  /** Raw byte length */
  size: number;
  /** Lowercase hex SHA-256 of the raw file bytes */
  sha256: string;
}

export interface CanonicalSkillHash {
  spec: typeof HASH_SPEC_VERSION;
  /** Lowercase 64-char hex SHA-256 of the canonical manifest */
  contentSha256Hex: string;
  /** Raw 32-byte SHA-256 digest (used directly as the SAS attestation nonce) */
  contentSha256Bytes: Uint8Array;
  /** Sorted manifest entries */
  files: SkillFileEntry[];
  /** Exact canonical manifest string that was hashed */
  manifest: string;
}

export interface RawSkillFile {
  path: string;
  content: Uint8Array;
}

export function sha256Bytes(data: Uint8Array | string): Uint8Array {
  return new Uint8Array(createHash("sha256").update(data).digest());
}

export function sha256Hex(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

function normalizePosixPath(p: string): string {
  return p.split(sep).join("/").replace(/^\.\/+/, "").replace(/^\/+/, "");
}

function compareUtf8(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/**
 * Compute the deterministic sol-skill-verify:v1 hash from an in-memory set of files.
 * Works identically for local directories, single SKILL.md/PAY.md files, and GitHub trees.
 */
export function hashSkillFiles(rawFiles: RawSkillFile[]): CanonicalSkillHash {
  if (rawFiles.length === 0) {
    throw new Error("Cannot hash an empty skill bundle (no files found).");
  }

  const seen = new Set<string>();
  const entries: SkillFileEntry[] = rawFiles.map((f) => {
    const normalized = normalizePosixPath(f.path);
    if (!normalized || normalized.includes("..")) {
      throw new Error(`Invalid relative skill file path: "${f.path}"`);
    }
    if (seen.has(normalized)) {
      throw new Error(`Duplicate skill file path: "${normalized}"`);
    }
    seen.add(normalized);
    return {
      path: normalized,
      size: f.content.byteLength,
      sha256: sha256Hex(f.content),
    };
  });

  entries.sort((a, b) => compareUtf8(a.path, b.path));

  const lines = [
    HASH_SPEC_VERSION,
    ...entries.map((e) => `${e.sha256}  ${e.path}`),
  ];
  const manifest = `${lines.join("\n")}\n`;
  const digest = sha256Bytes(Buffer.from(manifest, "utf8"));

  return {
    spec: HASH_SPEC_VERSION,
    contentSha256Hex: Buffer.from(digest).toString("hex"),
    contentSha256Bytes: digest,
    files: entries,
    manifest,
  };
}

function walkDirectory(
  rootDir: string,
  currentDir: string,
  ignoredNames: Set<string>,
  out: RawSkillFile[],
): void {
  const dirents = readdirSync(currentDir, { withFileTypes: true });
  dirents.sort((a, b) => compareUtf8(a.name, b.name));

  for (const dirent of dirents) {
    if (ignoredNames.has(dirent.name)) continue;
    const fullPath = join(currentDir, dirent.name);
    if (dirent.isDirectory()) {
      walkDirectory(rootDir, fullPath, ignoredNames, out);
    } else if (dirent.isFile()) {
      const rel = relative(rootDir, fullPath).split(sep).join(posix.sep);
      out.push({
        path: rel,
        content: readFileSync(fullPath),
      });
    }
  }
}

/**
 * Hash a local SKILL.md / PAY.md file OR an entire skill directory deterministically.
 */
export function hashLocalSkill(
  targetPath: string,
  ignoredNames: Set<string> = DEFAULT_IGNORED_NAMES,
): CanonicalSkillHash {
  const st = statSync(targetPath);
  if (st.isFile()) {
    return hashSkillFiles([
      {
        path: basename(targetPath),
        content: readFileSync(targetPath),
      },
    ]);
  }
  if (st.isDirectory()) {
    const files: RawSkillFile[] = [];
    walkDirectory(targetPath, targetPath, ignoredNames, files);
    return hashSkillFiles(files);
  }
  throw new Error(`Unsupported path type (expected file or directory): ${targetPath}`);
}
