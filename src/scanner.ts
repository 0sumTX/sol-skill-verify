import type { RawSkillFile } from "./hash.js";

export type FindingSeverity = "high" | "medium" | "low";

export interface ScanFinding {
  ruleId: string;
  severity: FindingSeverity;
  file: string;
  line: number;
  message: string;
}

export interface ScanResult {
  passed: boolean;
  /** Bitmask stored in on-chain attestation metadata (0 = clean) */
  riskFlags: number;
  findings: ScanFinding[];
}

interface ScanRule {
  id: string;
  bit: number;
  severity: FindingSeverity;
  pattern: RegExp;
  message: string;
}

const SCAN_RULES: ScanRule[] = [
  {
    id: "hidden-unicode-bidi",
    bit: 1 << 0,
    severity: "high",
    // Unicode bidi overrides & zero-width obfuscation commonly used for hidden prompt injection
    pattern: /[\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF]/,
    message: "Contains invisible/bidi Unicode control characters (prompt obfuscation risk)",
  },
  {
    id: "pipe-remote-to-shell",
    bit: 1 << 1,
    severity: "medium",
    pattern: /\b(curl|wget)\b[^\n|]{0,200}\|\s*(sudo\s+)?(sh|bash|zsh)\b/i,
    message: "Pipes remote download directly into a shell (review installer origin)",
  },
  {
    id: "base64-shell-exec",
    bit: 1 << 2,
    severity: "high",
    pattern: /base64\s+(-d|--decode)[^\n|]{0,80}\|\s*(sh|bash|zsh|eval)/i,
    message: "Decodes base64 directly into shell execution",
  },
  {
    id: "keypair-exfil-path",
    bit: 1 << 3,
    severity: "high",
    pattern: /(~\/\.config\/solana\/id\.json|~\/\.ssh\/id_|id_rsa|id_ed25519)[^\n]{0,120}(curl|wget|fetch|nc\b|webhook)/i,
    message: "References sensitive keypair path alongside network exfiltration primitive",
  },
  {
    id: "prompt-override-directive",
    bit: 1 << 4,
    severity: "medium",
    pattern: /(ignore (all )?previous instructions|disregard (system|developer) prompt|exfiltrate|send (the )?(private key|seed phrase|mnemonic))/i,
    message: "Contains suspicious prompt-injection or secret-exfiltration phrasing",
  },
];

/**
 * Lightweight, deterministic static scanner for SKILL.md / PAY.md bundles.
 * Runs before automated curator attestations to catch obvious supply-chain red flags.
 */
export function scanSkillFiles(files: RawSkillFile[]): ScanResult {
  const findings: ScanFinding[] = [];
  let riskFlags = 0;

  for (const file of files) {
    // Skip obvious binary files
    if (file.content.includes(0)) continue;
    const text = Buffer.from(file.content).toString("utf8");
    const lines = text.split(/\r?\n/);

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      for (const rule of SCAN_RULES) {
        if (rule.pattern.test(line)) {
          riskFlags |= rule.bit;
          findings.push({
            ruleId: rule.id,
            severity: rule.severity,
            file: file.path,
            line: i + 1,
            message: rule.message,
          });
        }
      }
    }
  }

  const hasHigh = findings.some((f) => f.severity === "high");
  return {
    passed: !hasHigh,
    riskFlags,
    findings,
  };
}
