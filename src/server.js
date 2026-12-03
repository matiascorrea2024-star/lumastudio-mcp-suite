#!/usr/bin/env node
/**
 * LumaStudio Local MCP Server (Strict JSON-RPC 2.0 over stdio, zero external dependencies).
 * Compatible with Claude Desktop, Cursor, Windsurf, VS Code Copilot & Antigravity.
 */
import readline from 'node:readline';
import {
  redactPii, restorePii, calcPaymentFees, auditSeoMetaRobots, auditShopifyStore,
  auditGeoLlmsTxt, auditDnsEmailAuth, detectTechStack,
} from './tools.js';

const SERVER_INFO = { name: 'lumastudio-mcp-suite', version: '1.1.0' };
const PROTOCOL_VERSION = '2024-11-05';

const TOOL_DEFS = [
  {
    name: 'redact_pii',
    description: 'Locally mask sensitive PII & secrets (emails, US SSNs, Luhn-verified credit cards, IBANs, phone numbers, API keys, custom client names) into reversible tokens like [EMAIL_1] before sending text to external LLMs.',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Raw text containing potential PII or secrets.' },
        customTerms: { type: 'array', items: { type: 'string' }, description: 'Optional list of custom names/terms to mask.' }
      },
      required: ['text']
    }
  },
  {
    name: 'restore_pii',
    description: 'Restore reversible PII tokens (e.g. [EMAIL_1]) back into their original values using the vault returned by redact_pii.',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Tokenized text to restore.' },
        vault: { type: 'object', description: 'Token-to-original map returned by redact_pii.' }
      },
      required: ['text', 'vault']
    }
  },
  {
    name: 'calc_payment_fees',
    description: 'Penny-exact forward ("charge X -> net") and reverse ("target net -> invoice X") fee calculator for Stripe, PayPal Wallet/Cards, Etsy (with $100 Offsite Ads cap), Shopify Payments, Gumroad & Custom rates.',
    inputSchema: {
      type: 'object',
      properties: {
        platform: {
          type: 'string',
          enum: ['stripe_us', 'stripe_intl', 'paypal_std', 'paypal_cards', 'paypal_intl', 'etsy_us', 'etsy_offsite', 'shopify_basic', 'shopify_adv', 'gumroad_direct', 'gumroad_discover', 'custom'],
          default: 'stripe_us'
        },
        amount: { type: 'number', description: 'Gross amount (forward) or desired net payout (reverse).' },
        mode: { type: 'string', enum: ['forward', 'reverse'], default: 'forward' },
        cogs: { type: 'number', description: 'Optional cost of goods sold.', default: 0 },
        customPct: { type: 'number', description: 'Custom percentage fee (0-95) when platform=custom.' },
        customFixed: { type: 'number', description: 'Custom fixed fee ($) when platform=custom.' }
      },
      required: ['amount']
    }
  },
  {
    name: 'audit_seo_meta_robots',
    description: 'Audit any public webpage for title/meta description lengths, resolved canonical match/duplicates, Open Graph & Twitter Card tags, JSON-LD types, RFC-9309 /robots.txt Disallow:/ blocks, and /sitemap.xml HEAD status.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Target public HTTP/HTTPS URL.' },
        checkRobots: { type: 'boolean', description: 'Also probe /robots.txt and /sitemap.xml.', default: true }
      },
      required: ['url']
    }
  },
  {
    name: 'audit_shopify_gmc_eaa',
    description: 'Audit any public Shopify or ecommerce URL for Google Merchant Center JSON-LD (MerchantReturnPolicy, OfferShippingDetails), EU EAA / WCAG 2.2 static signals (zoom locks, missing alt, overlays), and Mobile Hero LCP speed bottlenecks.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Public store or product URL to audit.' }
      },
      required: ['url']
    }
  },
  {
    name: 'audit_geo_llms_txt',
    description: 'Audit any public domain for AI Search (GEO) readiness: /llms.txt, /llms-full.txt, RFC-9309 robots.txt rules for 10 AI crawlers (GPTBot, OAI-SearchBot, PerplexityBot, ClaudeBot), JSON-LD Schema.org richness, and 0-100 GEO score.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Public HTTP/HTTPS domain URL to audit.' }
      },
      required: ['url']
    }
  },
  {
    name: 'audit_dns_email_auth',
    description: 'Audit live DNS email deliverability for any public domain: MX records, SPF (RFC 7208 10-lookup check), DMARC (RFC 7489 apex fallback & policy), and CAA records.',
    inputSchema: {
      type: 'object',
      properties: {
        domain: { type: 'string', description: 'Public domain name, URL, or email address to audit.' }
      },
      required: ['domain']
    }
  },
  {
    name: 'detect_tech_stack',
    description: 'Detect ecommerce platform, CMS, frontend framework, analytics pixels, marketing automation, payment gateways, and CDN/hosting stack for any public URL.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Public HTTP/HTTPS website URL to fingerprint.' }
      },
      required: ['url']
    }
  }
];

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

async function processSingle(req) {
  if (!req || typeof req !== 'object' || Array.isArray(req) || req.jsonrpc !== '2.0' || typeof req.method !== 'string') {
    return { jsonrpc: '2.0', id: (req && typeof req === 'object' && 'id' in req) ? req.id : null, error: { code: -32600, message: 'Invalid Request' } };
  }

  const isNotification = req.id === undefined;
  const { id, method, params } = req;

  if (method === 'notifications/initialized' || isNotification) {
    return null;
  }
  if (method === 'initialize') {
    return { jsonrpc: '2.0', id, result: { protocolVersion: PROTOCOL_VERSION, capabilities: { tools: {} }, serverInfo: SERVER_INFO } };
  }
  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }
  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: TOOL_DEFS } };
  }
  if (method === 'tools/call') {
    const name = params?.name;
    const args = (params && typeof params.arguments === 'object' && params.arguments !== null) ? params.arguments : {};
    const validTools = new Set([
      'redact_pii', 'restore_pii', 'calc_payment_fees', 'audit_seo_meta_robots',
      'audit_shopify_gmc_eaa', 'audit_geo_llms_txt', 'audit_dns_email_auth', 'detect_tech_stack',
    ]);
    if (!validTools.has(name)) {
      return { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown tool: ${String(name)}` } };
    }
    try {
      let data;
      if (name === 'redact_pii') data = redactPii(args);
      else if (name === 'restore_pii') data = restorePii(args);
      else if (name === 'calc_payment_fees') data = calcPaymentFees(args);
      else if (name === 'audit_seo_meta_robots') data = await auditSeoMetaRobots(args);
      else if (name === 'audit_shopify_gmc_eaa') data = await auditShopifyStore(args);
      else if (name === 'audit_geo_llms_txt') data = await auditGeoLlmsTxt(args);
      else if (name === 'audit_dns_email_auth') data = await auditDnsEmailAuth(args);
      else if (name === 'detect_tech_stack') data = await detectTechStack(args);

      return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify(data, null, 2) }] } };
    } catch (err) {
      return { jsonrpc: '2.0', id, result: { isError: true, content: [{ type: 'text', text: `Tool error: ${err?.message || String(err)}` }] } };
    }
  }
  return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch (_e) {
    send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
    return;
  }

  const run = async () => {
    if (Array.isArray(parsed)) {
      if (parsed.length === 0) {
        send({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } });
        return;
      }
      const responses = (await Promise.all(parsed.map((item) => processSingle(item)))).filter(Boolean);
      if (responses.length > 0) send(responses);
      return;
    }
    const resp = await processSingle(parsed);
    if (resp) send(resp);
  };

  run().catch((err) => {
    send({ jsonrpc: '2.0', id: null, error: { code: -32603, message: `Internal error: ${err?.message || 'unexpected'}` } });
  });
});
