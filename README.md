# CairoGuard-MCP — Cairo 2.x & Starknet Static Security Analyzer & MCP Server

**MIT Licensed** | Dedicated Single-Chain Starknet Security Public Good (`0` external npm dependencies)

CairoGuard-MCP is a zero-dependency Cairo 2.x and Starknet static security analyzer, OASIS SARIF `2.1.0` CI code-scanning linter, and dedicated Streamable-HTTP Model Context Protocol (MCP) server built for `Scarb`, `snforge`, GitHub Code Scanning, Claude Code, Cursor, and Windsurf.

## Features

- **16 Starknet-Native Cairo 2.x Rules (`CG-01` – `CG-16`)**: Unprotected `replace_class_syscall` upgrades, missing `#[l1_handler]` `from_address` checks, Account Abstraction `__execute__` missing zero-caller guards (`SNIP-6`/`SNIP-9`), external Dispatcher CEI reentrancy, unvalidated `library_call_syscall`, unsafe `felt252` narrowing (`try_into().unwrap()`), unvalidated `send_message_to_l1_syscall`, unbounded storage loops, and deprecated `#[external(v0)]` macros.
- **Zero-Dependency, Zero-Telemetry Posture**: `0` external npm packages, `0` outbound network calls, `0` secrets, and `0` user source code retention.
- **Dedicated Cloudflare Pages Functions MCP Endpoint (`https://cairoguard-mcp.pages.dev/mcp`)**:
  - Tools: `list_cairoguard_rules`, `audit_cairo_contract`, `generate_cairo_sarif`
  - Hard `128 KB` body cap (`HTTP 413`), `GET /mcp -> HTTP 405 Allow: POST`, Strict-CSP `default-src 'none'`, and `/.well-known/mcp/server-card.json` (`2025-12-11` schema).

## Quick Start & Verification

```bash
# 1. Run built-in fixture self-test (17 findings / 16 rules on vulnerable_vault.cairo; 0 FP on hardened_vault.cairo)
node cli/cairoguard_cli.mjs --self-test

# 2. Audit a Cairo 2.x contract or emit OASIS SARIF 2.1.0
node cli/cairoguard_cli.mjs --audit fixtures/vulnerable_vault.cairo
node cli/cairoguard_cli.mjs --sarif fixtures/vulnerable_vault.cairo

# 3. Verify public-export integrity, zero-taint hygiene, Strict-CSP, and full test suite
node cli/verify_cairoguard_public_stage.mjs --verify-stage
node --test tests/test_cairoguard_clean_public.mjs
```

## Grant Proposal & License

See `docs/STARKNET_24K_CLEAN_PORTAL_APPLICATION.md` and `LICENSE` (MIT).
