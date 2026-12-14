# Agent Guidelines — sol-skill-verify

- Standalone onchain verification layer for Solana `SKILL.md` and `PAY.md` bundles using the Solana Attestation Service (`22zoJMtdu4tQc2PzL74ZUT7FrwgB1Udec8DdW4yw4BdG`).
- Keep `src/hash.ts`, `src/merkle.ts`, and `skills/sol-skill-verify/references/spec.md` strictly synchronized; any breaking change to the canonical manifest or leaf format must bump the spec version string.
- Follow Solana documentation conventions (`onchain`, `offchain`, `mainnet-beta`, Program Derived Address / PDA, lamports / SOL).
- Never hardcode or implicitly read `~/.config/solana/id.json`; load keypairs only from explicit `--keypair` flags or project-scoped devnet fixtures.
- Run `npm run build && npm test` after every code change.
