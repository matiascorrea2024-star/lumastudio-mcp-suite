# LumaStudio Local MCP Suite (`lumastudio-mcp-suite`)

A **zero-dependency, 100% local Model Context Protocol (MCP) Server** giving AI agents (Claude Desktop, Cursor, Windsurf, VS Code Copilot, Antigravity) eight instant developer, privacy, SEO/GEO, deliverability, and ecommerce auditing tools—with **zero API keys, SSRF protection, and zero telemetry**.

## Tools Included (v1.1.0 — 8 Tools)

| Tool | What It Does |
|---|---|
| `redact_pii` | Collision-proof local masking of emails, US SSNs, Luhn-verified credit cards, IBANs, phone numbers, API keys (`sk-`, `sk_live_`, `AKIA`, `ghp_`), and custom terms into reversible tokens (`[EMAIL_1]`). |
| `restore_pii` | Single-pass safe restoration of tokenized AI outputs using the vault returned by `redact_pii`. |
| `calc_payment_fees` | Penny-exact forward & reverse ("charge $X to net $Y") fee math for **Stripe**, **PayPal Wallet & Cards**, **Etsy** (including exact `$100` Offsite Ads cap), **Shopify Payments**, **Gumroad**, and Custom rates. |
| `audit_seo_meta_robots` | SSRF-protected live HTTP audit of `<title>`, meta description, resolved canonical match/duplicates, Open Graph & Twitter tags, JSON-LD `@type`, RFC-9309 `/robots.txt` (with `Allow: /` override), and `HEAD /sitemap.xml`. |
| `audit_shopify_gmc_eaa` | SSRF-protected live HTTP audit of Shopify / ecommerce stores for parsed Google Merchant Center JSON-LD (`MerchantReturnPolicy`, `OfferShippingDetails`), EU EAA / WCAG 2.2 static signals, and Mobile Hero LCP bottlenecks. |
| `audit_geo_llms_txt` | AI Search (GEO) readiness auditor: checks `/llms.txt`, `/llms-full.txt`, RFC-9309 `robots.txt` policies for 10 AI crawlers (`GPTBot`, `OAI-SearchBot`, `PerplexityBot`, `ClaudeBot`), JSON-LD `@type` entities, and 0–100 GEO score. |
| `audit_dns_email_auth` | Live pure-DNS email deliverability auditor: `MX` records, `SPF` (RFC 7208 10-lookup limit check), `DMARC` (RFC 7489 apex fallback & policy), and `CAA`. |
| `detect_tech_stack` | Zero-browser technology fingerprinter for ecommerce platforms, CMS, frontend frameworks, analytics pixels, marketing automation, payment gateways, and CDN/hosting headers. |

## Quick Start (Zero Dependencies — Node.js 18+)

```bash
git clone https://github.com/matiascorrea2024-star/lumastudio-mcp-suite.git
cd lumastudio-mcp-suite
npm test
```

### Add to Claude Desktop / Cursor / Windsurf (`mcpServers`)

```json
{
  "mcpServers": {
    "lumastudio": {
      "command": "node",
      "args": ["/absolute/path/to/lumastudio-mcp-suite/src/server.js"]
    }
  }
}
```

## Glama MCP Server Listing

[![lumastudio-mcp-suite MCP server](https://glama.ai/mcp/servers/@matiascorrea2024-star/lumastudio-mcp-suite/badges/score.svg)](https://glama.ai/mcp/servers/@matiascorrea2024-star/lumastudio-mcp-suite)

Before installing locally, visit the [LumaStudio MCP Suite listing on Glama](https://glama.ai/mcp/servers/@matiascorrea2024-star/lumastudio-mcp-suite) to:

- Browse all 8 tools and check the automated security/quality score
- Test the server online using [MCP Inspector](https://glama.ai/mcp/inspector)

## Companion Browser Tools & Native Remediation Kits (By LumaStudio)

- **Free Browser-Local Tool Hub (zero signup):** https://matiascorrea2024-star.github.io/lumastudio-seo-tools/
- **Bulk Cloud APIs (17 Pay-Per-Event Apify Actors):** https://apify.com/lunastudio
- **Agency n8n Automation Pack (6 Production Workflows, $29 once):** https://matiascorrea6.gumroad.com/l/scpml
- **All-Access Founder Lifetime Bundle ($49 once):** https://matiascorrea6.gumroad.com/l/pirmr
- **VeilMark** (True Burn-In PDF Redaction + Reversible AI PII Vault): https://veilmark-studio.surge.sh/
- **A11yBrief** (22-Rule WCAG 2.2 & EU EAA Auditor + 9-File Shopify OS 2.0 Fix Kit): https://a11ybrief.surge.sh/
- **MerchantSchema Guard** (Shopify GMC Schema + Mobile LCP OS 2.0 Fix Kit): https://matiascorrea2024-star.github.io/lumastudio-seo-tools/merchantschema/
- **ClauseDiff** (Browser-Local Contract Redline & Risk Diff): https://clausediff.surge.sh/
- **ScopeMint** (Interactive 1-Page Proposal & Invoice Calculator): https://scopemint.surge.sh/

## License
MIT © Matias Correa (LumaStudio)
