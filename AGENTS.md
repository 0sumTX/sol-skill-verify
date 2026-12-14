# sol-skill-verify Agent Guidelines

- Standalone Solana trust layer for `SKILL.md` and `PAY.md` verification via Solana Attestation Service (`22zoJMtdu4tQc2PzL74ZUT7FrwgB1Udec8DdW4yw4BdG`).
- Keep `src/hash.ts` and `skills/sol-skill-verify/references/spec.md` strictly synchronized — any change to the canonical manifest format must bump `sol-skill-verify:v1`.
- Never hardcode or read `~/.config/solana/id.json` implicitly; keypairs are only loaded from explicit `--keypair` CLI flags or local devnet test fixtures.
- Run `npm run build && npm test` after code changes; run `npm run test:devnet` to verify live SAS devnet transactions.
