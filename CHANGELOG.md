# Changelog

All notable changes to `lumastudio-mcp-suite` are documented in this file.

## [1.1.0] - 2026-12-04
### Added
- Non-root Alpine `Dockerfile` for reproducible containerized MCP inspection and Glama quality verification.
- GitHub Actions CI workflow running automated JSON-RPC 2.0, PII redaction, fee math, and 14-vector SSRF tests on Node 20.
- `SECURITY.md` policy and structured release tags.

## [1.0.0] - 2026-12-03
### Added
- Initial release with 5 zero-dependency MCP tools (`redact_pii`, `restore_pii`, `calc_payment_fees`, `audit_seo_meta_robots`, `audit_shopify_gmc_eaa`) and strict SSRF guardrails.
