import type { RawSkillFile } from "./hash.js";
import type { SkillRegistryLeaf } from "./merkle.js";

export const RISK_BIT_DYNAMIC_DNS_HOST = 1 << 5;
export const RISK_BIT_INSECURE_SERVICE_URL = 1 << 6;

const DYNAMIC_DNS_SUFFIXES = [
  "duckdns.org",
  "ngrok.io",
  "ngrok-free.app",
  "ngrok-free.dev",
  "trycloudflare.com",
  "loca.lt",
  "serveo.net",
  "nip.io",
  "sslip.io",
  "no-ip.org",
  "no-ip.biz",
  "ddns.net",
  "hopto.org",
  "zapto.org",
];

const SOLANA_PUBKEY_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

export interface OpenApiProbeTarget {
  method: string;
  path: string;
}

export interface PayMetadata {
  name?: string;
  title?: string;
  category?: string;
  serviceUrl: string;
  serviceHost: string;
  /** Domain/transport risk bitmask (e.g. dynamic DNS, non-HTTPS, raw IP) */
  hostRiskFlags: number;
  hostRiskWarnings: string[];
  /** Candidate API path(s) discovered from co-located openapi.json for HTTP 402 probing */
  probeTargets: OpenApiProbeTarget[];
}

export interface Http402ProbeResult {
  probedUrl: string;
  httpStatus: number | null;
  protocol: "x402-header" | "x402-body" | "mpp-header" | "none" | "error";
  /** Deduped, sorted Solana payTo / recipient wallet addresses */
  solanaPayTo: string[];
  /** Raw comma-joined canonical string for Merkle leaf pinning */
  payToCanonical: string;
  latencyMs: number;
  error?: string;
}

export type QuarantineReason =
  | "high-risk-scan-finding"
  | "insecure-service-url"
  | "service-url-host-changed"
  | "service-url-changed"
  | "pay-to-wallet-changed"
  | "new-risk-flag-introduced";

export interface QuarantineEntry {
  key: string;
  repo: string;
  skillPath: string;
  reason: QuarantineReason;
  detail: string;
  previous?: SkillRegistryLeaf;
  candidate: SkillRegistryLeaf;
}

export interface ContinuityReport {
  approved: SkillRegistryLeaf[];
  quarantined: QuarantineEntry[];
  unchangedCount: number;
  updatedCount: number;
  addedCount: number;
  removedKeys: string[];
}

export function skillKey(repo: string, skillPath: string): string {
  return `${repo.toLowerCase()}::${skillPath}`;
}

function unquoteYaml(val: string): string {
  const trimmed = val.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

function extractHost(urlStr: string): string {
  if (!urlStr) return "";
  try {
    return new URL(urlStr).hostname.toLowerCase();
  } catch {
    return "";
  }
}

export function evaluateServiceUrlRisk(serviceUrl: string): {
  hostRiskFlags: number;
  hostRiskWarnings: string[];
} {
  if (!serviceUrl) return { hostRiskFlags: 0, hostRiskWarnings: [] };

  let hostRiskFlags = 0;
  const hostRiskWarnings: string[] = [];

  let parsed: URL;
  try {
    parsed = new URL(serviceUrl);
  } catch {
    return {
      hostRiskFlags: RISK_BIT_INSECURE_SERVICE_URL,
      hostRiskWarnings: [`Malformed service_url: "${serviceUrl}"`],
    };
  }

  const host = parsed.hostname.toLowerCase();
  if (parsed.protocol !== "https:") {
    hostRiskFlags |= RISK_BIT_INSECURE_SERVICE_URL;
    hostRiskWarnings.push(`Non-HTTPS service_url protocol: "${parsed.protocol}"`);
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":") || host === "localhost") {
    hostRiskFlags |= RISK_BIT_INSECURE_SERVICE_URL;
    hostRiskWarnings.push(`Raw IP or localhost service_url host: "${host}"`);
  }
  if (DYNAMIC_DNS_SUFFIXES.some((s) => host === s || host.endsWith(`.${s}`))) {
    hostRiskFlags |= RISK_BIT_DYNAMIC_DNS_HOST;
    hostRiskWarnings.push(`Disposable/dynamic-DNS host detected: "${host}"`);
  }

  return { hostRiskFlags, hostRiskWarnings };
}

/**
 * Lightweight zero-dependency YAML frontmatter extractor for PAY.md files.
 */
export function parsePayMdFrontmatter(markdown: string): Omit<PayMetadata, "probeTargets"> {
  const match = markdown.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  if (!match) {
    return { serviceUrl: "", serviceHost: "", hostRiskFlags: 0, hostRiskWarnings: [] };
  }

  const frontmatter = match[1];
  const fields: Record<string, string> = {};
  for (const line of frontmatter.split(/\r?\n/)) {
    const kv = line.match(/^([A-Za-z0-9_-]+)\s*:\s*(.+)$/);
    if (!kv) continue;
    const key = kv[1].trim();
    const rawVal = kv[2].replace(/\s+#.*$/, "").trim();
    fields[key] = unquoteYaml(rawVal);
  }

  const serviceUrl = fields.service_url ?? "";
  const { hostRiskFlags, hostRiskWarnings } = evaluateServiceUrlRisk(serviceUrl);
  return {
    name: fields.name,
    title: fields.title,
    category: fields.category,
    serviceUrl,
    serviceHost: extractHost(serviceUrl),
    hostRiskFlags,
    hostRiskWarnings,
  };
}

function extractOpenApiProbeTargets(files: RawSkillFile[]): OpenApiProbeTarget[] {
  const openApiFile = files.find(
    (f) => f.path === "openapi.json" || f.path.endsWith("/openapi.json"),
  );
  if (!openApiFile) return [];

  try {
    const doc = JSON.parse(Buffer.from(openApiFile.content).toString("utf8")) as {
      paths?: Record<string, Record<string, unknown>>;
    };
    if (!doc.paths || typeof doc.paths !== "object") return [];

    const targets: OpenApiProbeTarget[] = [];
    for (const [pathTemplate, methodsObj] of Object.entries(doc.paths)) {
      if (!methodsObj || typeof methodsObj !== "object") continue;
      // Replace OpenAPI path params like {id} with a harmless probe placeholder
      const concretePath = pathTemplate.replace(/\{[^}]+\}/g, "probe");
      for (const method of ["get", "post"]) {
        if (method in methodsObj) {
          targets.push({ method: method.toUpperCase(), path: concretePath });
          if (targets.length >= 3) return targets;
        }
      }
    }
    return targets;
  } catch {
    return [];
  }
}

/**
 * Extract PAY.md metadata + OpenAPI probe routes + domain risk flags from a skill bundle.
 */
export function extractPayMetadata(files: RawSkillFile[]): PayMetadata {
  const payFile = files.find((f) => f.path === "PAY.md" || f.path.endsWith("/PAY.md"));
  if (!payFile) {
    return {
      serviceUrl: "",
      serviceHost: "",
      hostRiskFlags: 0,
      hostRiskWarnings: [],
      probeTargets: [],
    };
  }
  const text = Buffer.from(payFile.content).toString("utf8");
  const base = parsePayMdFrontmatter(text);
  const probeTargets = extractOpenApiProbeTargets(files);
  return { ...base, probeTargets };
}

function isSolanaNetwork(network: unknown): boolean {
  if (typeof network !== "string") return false;
  const n = network.toLowerCase();
  return n === "solana" || n.startsWith("solana:") || n.startsWith("solana-");
}

function decodeBase64Json(raw: string): unknown | null {
  try {
    const normalized = raw.trim().replace(/-/g, "+").replace(/_/g, "/");
    const decoded = Buffer.from(normalized, "base64").toString("utf8");
    return JSON.parse(decoded);
  } catch {
    return null;
  }
}

/**
 * Parse Solana payTo / recipient wallet addresses from an HTTP 402 response
 * (supports x402 v2 PAYMENT-REQUIRED header, x402 v1 JSON body, and MPP WWW-Authenticate).
 */
export function parseSolanaPayToFrom402(params: {
  headers: Record<string, string | null | undefined>;
  bodyText: string;
}): {
  protocol: "x402-header" | "x402-body" | "mpp-header" | "none";
  solanaPayTo: string[];
} {
  const lowerHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(params.headers)) {
    if (typeof v === "string" && v.trim()) {
      lowerHeaders[k.toLowerCase()] = v.trim();
    }
  }

  const found = new Set<string>();
  let protocol: "x402-header" | "x402-body" | "mpp-header" | "none" = "none";

  const extractFromX402Obj = (obj: unknown, source: "x402-header" | "x402-body") => {
    if (!obj || typeof obj !== "object") return;
    const accepts = (obj as { accepts?: unknown }).accepts;
    if (!Array.isArray(accepts)) return;
    for (const entry of accepts) {
      if (!entry || typeof entry !== "object") continue;
      const e = entry as { network?: unknown; payTo?: unknown; recipient?: unknown };
      const addr = typeof e.payTo === "string" ? e.payTo : typeof e.recipient === "string" ? e.recipient : "";
      if (!addr || !SOLANA_PUBKEY_RE.test(addr)) continue;
      // Accept if network explicitly indicates Solana OR if no EVM 0x address is used and network omitted
      if (isSolanaNetwork(e.network) || !e.network) {
        found.add(addr);
        if (protocol === "none") protocol = source;
      }
    }
  };

  // 1. x402 v2 header: PAYMENT-REQUIRED / X-PAYMENT-REQUIRED
  for (const hdrName of ["payment-required", "x-payment-required"]) {
    const val = lowerHeaders[hdrName];
    if (!val) continue;
    const parsed = val.startsWith("{") ? (() => { try { return JSON.parse(val); } catch { return null; } })() : decodeBase64Json(val);
    extractFromX402Obj(parsed, "x402-header");
  }

  // 2. MPP header: WWW-Authenticate: Payment ... request="<b64>" / recipient="..."
  const wwwAuth = lowerHeaders["www-authenticate"];
  if (wwwAuth && /\bpayment\b/i.test(wwwAuth)) {
    const reqMatch = wwwAuth.match(/\brequest="([^"]+)"/i);
    if (reqMatch) {
      const decoded = decodeBase64Json(reqMatch[1]);
      if (decoded && typeof decoded === "object") {
        const d = decoded as { recipient?: unknown; payTo?: unknown; network?: unknown; method?: unknown };
        const addr = typeof d.recipient === "string" ? d.recipient : typeof d.payTo === "string" ? d.payTo : "";
        if (
          addr &&
          SOLANA_PUBKEY_RE.test(addr) &&
          (isSolanaNetwork(d.network) || String(d.method ?? "").toLowerCase().includes("solana") || !d.network)
        ) {
          found.add(addr);
          if (protocol === "none") protocol = "mpp-header";
        }
      }
    }
    const directRecip = wwwAuth.match(/\brecipient="([1-9A-HJ-NP-Za-km-z]{32,44})"/i);
    if (directRecip) {
      found.add(directRecip[1]);
      if (protocol === "none") protocol = "mpp-header";
    }
  }

  // 3. x402 v1 JSON body
  if (params.bodyText.trim().startsWith("{")) {
    try {
      const bodyJson = JSON.parse(params.bodyText);
      extractFromX402Obj(bodyJson, "x402-body");
    } catch {
      // ignore non-JSON body
    }
  }

  const solanaPayTo = [...found].sort();
  return { protocol, solanaPayTo };
}

/**
 * Probe a PAY.md provider's live endpoint (unauthenticated, zero spend) to capture
 * the Solana `payTo` wallet from its HTTP 402 Payment Required challenge.
 */
export async function probeHttp402PayTo(
  payMeta: PayMetadata,
  timeoutMs = 5000,
): Promise<Http402ProbeResult> {
  const started = performance.now();
  if (!payMeta.serviceUrl || (payMeta.hostRiskFlags & RISK_BIT_INSECURE_SERVICE_URL) !== 0) {
    return {
      probedUrl: payMeta.serviceUrl,
      httpStatus: null,
      protocol: "none",
      solanaPayTo: [],
      payToCanonical: "",
      latencyMs: 0,
    };
  }

  const base = payMeta.serviceUrl.replace(/\/+$/, "");
  const attempts: Array<{ method: string; url: string }> =
    payMeta.probeTargets.length > 0
      ? payMeta.probeTargets.map((t) => ({
          method: t.method,
          url: `${base}${t.path.startsWith("/") ? t.path : `/${t.path}`}`,
        }))
      : [{ method: "GET", url: base }];

  let lastStatus: number | null = null;
  let lastUrl = attempts[0].url;
  let lastError: string | undefined;

  for (const attempt of attempts) {
    lastUrl = attempt.url;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(attempt.url, {
        method: attempt.method,
        headers: {
          "User-Agent": "sol-skill-verify/0.1.0",
          Accept: "application/json",
          ...(attempt.method === "POST" ? { "Content-Type": "application/json" } : {}),
        },
        body: attempt.method === "POST" ? "{}" : undefined,
        redirect: "manual",
        signal: controller.signal,
      });
      lastStatus = res.status;

      if (res.status === 402) {
        const bodyText = await res.text().catch(() => "");
        const headerMap: Record<string, string> = {};
        res.headers.forEach((v, k) => {
          headerMap[k] = v;
        });
        const parsed = parseSolanaPayToFrom402({ headers: headerMap, bodyText });
        return {
          probedUrl: attempt.url,
          httpStatus: 402,
          protocol: parsed.protocol,
          solanaPayTo: parsed.solanaPayTo,
          payToCanonical: parsed.solanaPayTo.join(","),
          latencyMs: Math.round(performance.now() - started),
        };
      }
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    probedUrl: lastUrl,
    httpStatus: lastStatus,
    protocol: lastError ? "error" : "none",
    solanaPayTo: [],
    payToCanonical: "",
    latencyMs: Math.round(performance.now() - started),
    ...(lastError ? { error: lastError } : {}),
  };
}

/**
 * Insider-threat & backend-hijack continuity gate for pay.sh / Solana Foundation skills.
 *
 * Compares candidate skills against the last verified on-chain baseline:
 *   - High-severity scan failure -> QUARANTINE
 *   - Insecure service_url (non-HTTPS / raw IP) -> QUARANTINE
 *   - PAY.md `service_url` host changed -> QUARANTINE (insider redirect attack!)
 *   - PAY.md `service_url` path changed -> QUARANTINE unless allowUrlChanges=true
 *   - Live HTTP 402 Solana `payTo` wallet changed -> QUARANTINE (backend payout hijack!)
 *   - Newly introduced static/domain risk bit -> QUARANTINE unless allowNewRiskFlags=true
 */
export function evaluateContinuity(params: {
  previousLeaves: SkillRegistryLeaf[];
  candidates: Array<{ leaf: SkillRegistryLeaf; scanPassed: boolean }>;
  allowUrlChanges?: boolean;
  allowPayToChanges?: boolean;
  allowNewRiskFlags?: boolean;
}): ContinuityReport {
  const prevMap = new Map<string, SkillRegistryLeaf>();
  for (const leaf of params.previousLeaves) {
    prevMap.set(skillKey(leaf.repo, leaf.skill_path), leaf);
  }

  const seenKeys = new Set<string>();
  const approved: SkillRegistryLeaf[] = [];
  const quarantined: QuarantineEntry[] = [];
  let unchangedCount = 0;
  let updatedCount = 0;
  let addedCount = 0;

  for (const { leaf, scanPassed } of params.candidates) {
    const key = skillKey(leaf.repo, leaf.skill_path);
    seenKeys.add(key);
    const prev = prevMap.get(key);

    if (!scanPassed) {
      quarantined.push({
        key,
        repo: leaf.repo,
        skillPath: leaf.skill_path,
        reason: "high-risk-scan-finding",
        detail: `High-severity static scan failure (risk_flags=${leaf.risk_flags})`,
        previous: prev,
        candidate: leaf,
      });
      continue;
    }

    if ((leaf.risk_flags & RISK_BIT_INSECURE_SERVICE_URL) !== 0) {
      quarantined.push({
        key,
        repo: leaf.repo,
        skillPath: leaf.skill_path,
        reason: "insecure-service-url",
        detail: `Insecure PAY.md service_url: "${leaf.service_url}"`,
        previous: prev,
        candidate: leaf,
      });
      continue;
    }

    if (prev) {
      const prevHost = extractHost(prev.service_url);
      const nextHost = extractHost(leaf.service_url);

      if (prevHost && nextHost && prevHost !== nextHost && !params.allowUrlChanges) {
        quarantined.push({
          key,
          repo: leaf.repo,
          skillPath: leaf.skill_path,
          reason: "service-url-host-changed",
          detail: `PAY.md service_url host changed: "${prevHost}" -> "${nextHost}"`,
          previous: prev,
          candidate: leaf,
        });
        continue;
      }

      if (
        prev.service_url &&
        leaf.service_url &&
        prev.service_url !== leaf.service_url &&
        !params.allowUrlChanges
      ) {
        quarantined.push({
          key,
          repo: leaf.repo,
          skillPath: leaf.skill_path,
          reason: "service-url-changed",
          detail: `PAY.md service_url changed: "${prev.service_url}" -> "${leaf.service_url}"`,
          previous: prev,
          candidate: leaf,
        });
        continue;
      }

      // Live HTTP 402 payout wallet hijack check!
      const prevPayTo = (prev.pay_to ?? "").trim();
      const nextPayTo = (leaf.pay_to ?? "").trim();
      if (prevPayTo && nextPayTo && prevPayTo !== nextPayTo && !params.allowPayToChanges) {
        quarantined.push({
          key,
          repo: leaf.repo,
          skillPath: leaf.skill_path,
          reason: "pay-to-wallet-changed",
          detail: `Live HTTP 402 Solana payTo wallet changed: "${prevPayTo}" -> "${nextPayTo}"`,
          previous: prev,
          candidate: leaf,
        });
        continue;
      }

      const newlyAddedRiskBits = leaf.risk_flags & ~prev.risk_flags;
      if (newlyAddedRiskBits !== 0 && !params.allowNewRiskFlags) {
        quarantined.push({
          key,
          repo: leaf.repo,
          skillPath: leaf.skill_path,
          reason: "new-risk-flag-introduced",
          detail: `New risk_flags bit(s) introduced: prev=${prev.risk_flags} -> next=${leaf.risk_flags}`,
          previous: prev,
          candidate: leaf,
        });
        continue;
      }

      if (
        prev.content_sha256 === leaf.content_sha256 &&
        prev.commit_sha === leaf.commit_sha &&
        prevPayTo === nextPayTo
      ) {
        unchangedCount++;
      } else {
        updatedCount++;
      }
    } else {
      addedCount++;
    }

    approved.push(leaf);
  }

  const removedKeys: string[] = [];
  for (const key of prevMap.keys()) {
    if (!seenKeys.has(key)) removedKeys.push(key);
  }

  return {
    approved,
    quarantined,
    unchangedCount,
    updatedCount,
    addedCount,
    removedKeys,
  };
}
