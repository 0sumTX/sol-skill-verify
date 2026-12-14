import { hashSkillFiles, type CanonicalSkillHash, type RawSkillFile } from "./hash.js";
import { scanSkillFiles, type ScanResult } from "./scanner.js";

export interface GitHubTarget {
  owner: string;
  repo: string;
  /** Optional branch, tag, or commit SHA (defaults to repo default branch) */
  ref?: string;
  /** Optional relative file or directory path inside the repo */
  path?: string;
}

export interface FetchedGitHubSkill {
  repo: string;
  skillPath: string;
  commitSha: string;
  ref: string;
  files: RawSkillFile[];
  hash: CanonicalSkillHash;
  scan: ScanResult;
}

export const DEFAULT_SOLANA_FOUNDATION_REPOS = [
  "solana-foundation/solana-dev-skill",
  "solana-foundation/pay-skills",
];

function githubHeaders(): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "User-Agent": "sol-skill-verify/0.1.0",
  };
  if (process.env.GITHUB_TOKEN) {
    headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  }
  return headers;
}

const RETRYABLE_STATUSES = new Set([429, 500, 502, 503, 504]);

async function fetchWithRetry(
  url: string,
  init: RequestInit,
  maxAttempts = 4,
): Promise<Response> {
  let lastErr: unknown;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const res = await fetch(url, init);
      if (res.ok || !RETRYABLE_STATUSES.has(res.status) || attempt === maxAttempts) {
        return res;
      }
      const retryAfter = Number(res.headers.get("retry-after") ?? "");
      const delayMs =
        Number.isFinite(retryAfter) && retryAfter > 0
          ? Math.min(retryAfter * 1000, 10_000)
          : 500 * 2 ** (attempt - 1);
      await new Promise((r) => setTimeout(r, delayMs));
    } catch (err) {
      lastErr = err;
      if (attempt === maxAttempts) throw err;
      await new Promise((r) => setTimeout(r, 500 * 2 ** (attempt - 1)));
    }
  }
  throw lastErr;
}

async function fetchJson<T>(url: string): Promise<T> {
  const res = await fetchWithRetry(url, { headers: githubHeaders() });
  if (!res.ok) {
    const body = await res.text().catch(() => "");
    throw new Error(`GitHub API ${res.status} for ${url}: ${body.slice(0, 200)}`);
  }
  return (await res.json()) as T;
}

async function fetchRawBytes(url: string): Promise<Uint8Array> {
  const res = await fetchWithRetry(url, {
    headers: { "User-Agent": "sol-skill-verify/0.1.0" },
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch raw file ${url}: HTTP ${res.status}`);
  }
  return new Uint8Array(await res.arrayBuffer());
}

/**
 * Parse a GitHub shorthand or URL into { owner, repo, ref, path }.
 * Supported inputs:
 *   - solana-foundation/solana-dev-skill
 *   - solana-foundation/solana-dev-skill@<sha-or-branch>
 *   - solana-foundation/pay-skills/providers/solana-foundation/rpc
 *   - https://github.com/owner/repo
 *   - https://github.com/owner/repo/tree/<ref>/<path>
 *   - https://github.com/owner/repo/blob/<ref>/<path>
 */
export function parseGitHubTarget(input: string): GitHubTarget | null {
  const trimmed = input.trim();

  if (trimmed.startsWith("https://github.com/") || trimmed.startsWith("http://github.com/")) {
    const url = new URL(trimmed);
    const parts = url.pathname.replace(/^\/+|\/+$/g, "").split("/");
    if (parts.length < 2) return null;
    const owner = parts[0];
    const repo = parts[1].replace(/\.git$/, "");
    if (parts.length >= 4 && (parts[2] === "tree" || parts[2] === "blob")) {
      const ref = parts[3];
      const subPath = parts.slice(4).join("/");
      return { owner, repo, ref, path: subPath || undefined };
    }
    return { owner, repo };
  }

  // Shorthand: github:owner/repo[@ref][/path] or owner/repo[@ref][/path]
  const clean = trimmed.replace(/^github:/, "");
  if (clean.startsWith(".") || clean.startsWith("/") || clean.startsWith("~")) {
    return null;
  }

  const parts = clean.split("/");
  if (parts.length < 2) return null;
  const owner = parts[0];
  let repoPart = parts[1];
  let ref: string | undefined;

  if (repoPart.includes("@")) {
    const [r, refStr] = repoPart.split("@", 2);
    repoPart = r;
    ref = refStr;
  }

  const restPath = parts.slice(2).join("/");
  if (!owner || !repoPart || !/^[A-Za-z0-9_.-]+$/.test(owner) || !/^[A-Za-z0-9_.-]+$/.test(repoPart)) {
    return null;
  }

  return {
    owner,
    repo: repoPart,
    ref,
    path: restPath || undefined,
  };
}

interface GitHubRepoInfo {
  default_branch: string;
}

interface GitHubCommitInfo {
  sha: string;
}

interface GitHubTreeEntry {
  path: string;
  type: "blob" | "tree" | "commit";
  sha: string;
  size?: number;
}

interface GitHubTreeResponse {
  sha: string;
  tree: GitHubTreeEntry[];
  truncated: boolean;
}

export async function resolveCommitSha(
  owner: string,
  repo: string,
  ref?: string,
): Promise<{ commitSha: string; ref: string }> {
  let targetRef = ref;
  if (!targetRef) {
    const info = await fetchJson<GitHubRepoInfo>(
      `https://api.github.com/repos/${owner}/${repo}`,
    );
    targetRef = info.default_branch;
  }
  if (/^[0-9a-f]{40}$/i.test(targetRef)) {
    return { commitSha: targetRef.toLowerCase(), ref: targetRef.toLowerCase() };
  }
  const commit = await fetchJson<GitHubCommitInfo>(
    `https://api.github.com/repos/${owner}/${repo}/commits/${encodeURIComponent(targetRef)}`,
  );
  return { commitSha: commit.sha, ref: targetRef };
}

async function fetchRepoTree(
  owner: string,
  repo: string,
  commitSha: string,
): Promise<GitHubTreeEntry[]> {
  const res = await fetchJson<GitHubTreeResponse>(
    `https://api.github.com/repos/${owner}/${repo}/git/trees/${commitSha}?recursive=1`,
  );
  return res.tree;
}

/**
 * Fetch a single skill file or skill directory from GitHub at an immutable commit SHA,
 * hash it canonically (sol-skill-verify:v1), and run the static safety scanner.
 */
export async function fetchGitHubSkill(target: GitHubTarget): Promise<FetchedGitHubSkill> {
  const { owner, repo } = target;
  const { commitSha, ref } = await resolveCommitSha(owner, repo, target.ref);
  const tree = await fetchRepoTree(owner, repo, commitSha);
  const blobs = tree.filter((e) => e.type === "blob");

  const normalizedSubpath = target.path?.replace(/^\/+|\/+$/g, "") ?? "";

  let matchedBlobs: GitHubTreeEntry[];
  let stripPrefix = "";

  if (!normalizedSubpath) {
    // Check if there is a root SKILL.md or PAY.md; if so, bundle root skill directory (excluding .github)
    matchedBlobs = blobs.filter(
      (b) => !b.path.startsWith(".github/") && !b.path.startsWith(".git/"),
    );
  } else {
    const exactFile = blobs.find((b) => b.path === normalizedSubpath);
    if (exactFile) {
      matchedBlobs = [exactFile];
      const idx = normalizedSubpath.lastIndexOf("/");
      stripPrefix = idx >= 0 ? normalizedSubpath.slice(0, idx + 1) : "";
    } else {
      const dirPrefix = `${normalizedSubpath}/`;
      matchedBlobs = blobs.filter((b) => b.path.startsWith(dirPrefix));
      stripPrefix = dirPrefix;
    }
  }

  if (matchedBlobs.length === 0) {
    throw new Error(
      `No files found in ${owner}/${repo}@${commitSha.slice(0, 8)} at path "${normalizedSubpath || "/"}"`,
    );
  }

  const rawFiles: RawSkillFile[] = await Promise.all(
    matchedBlobs.map(async (blob) => {
      const rawUrl = `https://raw.githubusercontent.com/${owner}/${repo}/${commitSha}/${blob.path}`;
      const content = await fetchRawBytes(rawUrl);
      const relPath = stripPrefix && blob.path.startsWith(stripPrefix)
        ? blob.path.slice(stripPrefix.length)
        : blob.path;
      return { path: relPath, content };
    }),
  );

  const hash = hashSkillFiles(rawFiles);
  const scan = scanSkillFiles(rawFiles);

  return {
    repo: `${owner}/${repo}`,
    skillPath: normalizedSubpath || ".",
    commitSha,
    ref,
    files: rawFiles,
    hash,
    scan,
  };
}

export interface DiscoveredSkillRef {
  repo: string;
  skillPath: string;
  manifestFile: string;
  commitSha: string;
  ref: string;
}

/**
 * Automatically discover all SKILL.md and PAY.md bundles in one or more GitHub repos.
 * Used for zero-touch backfill of Solana Foundation skills.
 */
export async function discoverSkillsInRepo(
  repoFullName: string,
  ref?: string,
  limit = Infinity,
): Promise<{
  commitSha: string;
  ref: string;
  totalDiscovered: number;
  skills: FetchedGitHubSkill[];
}> {
  const [owner, repo] = repoFullName.split("/");
  if (!owner || !repo) {
    throw new Error(`Invalid repo name "${repoFullName}" (expected owner/repo)`);
  }

  const { commitSha, ref: resolvedRef } = await resolveCommitSha(owner, repo, ref);
  const tree = await fetchRepoTree(owner, repo, commitSha);
  const blobs = tree.filter((e) => e.type === "blob");

  // Locate every SKILL.md or PAY.md in the repo
  const skillManifests = blobs.filter((b) => {
    const base = b.path.split("/").pop() ?? "";
    return base === "SKILL.md" || base === "PAY.md";
  });

  // Deduplicate skill directories
  const skillDirs = new Map<string, string>();
  for (const m of skillManifests) {
    const idx = m.path.lastIndexOf("/");
    const dir = idx >= 0 ? m.path.slice(0, idx) : ".";
    if (!skillDirs.has(dir)) {
      skillDirs.set(dir, m.path);
    }
  }

  const results: FetchedGitHubSkill[] = [];
  for (const [dir] of skillDirs) {
    if (results.length >= limit) break;
    const dirPrefix = dir === "." ? "" : `${dir}/`;
    const dirBlobs = blobs.filter((b) => {
      if (b.path.startsWith(".github/") || b.path.startsWith(".git/")) return false;
      if (dir === ".") {
        // Include root files and direct skill folders (references/, scripts/, assets/)
        // without swallowing nested sibling skills if multiple skills live under subdirs.
        return true;
      }
      return b.path.startsWith(dirPrefix);
    });

    // If root SKILL.md exists alongside sub-skills, exclude other sub-skill folders
    const otherDirs = [...skillDirs.keys()].filter((d) => d !== "." && d !== dir);
    const scopedBlobs = dirBlobs.filter((b) => {
      if (dir !== ".") return true;
      return !otherDirs.some((od) => b.path.startsWith(`${od}/`));
    });

    const rawFiles: RawSkillFile[] = await Promise.all(
      scopedBlobs.map(async (blob) => {
        const rawUrl = `https://raw.githubusercontent.com/${owner}/${repo}/${commitSha}/${blob.path}`;
        const content = await fetchRawBytes(rawUrl);
        const relPath = dirPrefix && blob.path.startsWith(dirPrefix)
          ? blob.path.slice(dirPrefix.length)
          : blob.path;
        return { path: relPath, content };
      }),
    );

    const hash = hashSkillFiles(rawFiles);
    const scan = scanSkillFiles(rawFiles);

    results.push({
      repo: repoFullName,
      skillPath: dir,
      commitSha,
      ref: resolvedRef,
      files: rawFiles,
      hash,
      scan,
    });
  }

  return { commitSha, ref: resolvedRef, totalDiscovered: skillDirs.size, skills: results };
}
