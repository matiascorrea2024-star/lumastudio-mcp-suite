import dns from 'node:dns/promises';
import net from 'node:net';

const USER_AGENT = 'Mozilla/5.0 (compatible; LumaStudioMCP/1.0; +https://matiascorrea2024-star.github.io/lumastudio-seo-tools/)';
const MAX_BODY_BYTES = 2 * 1024 * 1024;
const MAX_REDIRECTS = 5;

// ---------------------------------------------------------------------------
// SSRF-Safe URL Validation & Bounded Fetch Helper
// ---------------------------------------------------------------------------
export function isPrivateIp(rawIp) {
  const ip = String(rawIp || '').replace(/^\[|\]$/g, '').toLowerCase();
  if (!ip) return true;
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true; // multicast / reserved
    return false;
  }
  if (net.isIPv6(ip)) {
    const bare = ip.split('%')[0];
    if (bare === '::1' || bare === '::') return true;
    if (/^(fc|fd)[0-9a-f]{2}:/i.test(bare) || /^fe[89ab][0-9a-f]:/i.test(bare)) return true;
    if (/^ff[0-9a-f]{2}:/i.test(bare)) return true;
    const v4Mapped = bare.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
    if (v4Mapped) return isPrivateIp(v4Mapped[1]);
    const v4Hex = bare.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
    if (v4Hex) {
      const hi = parseInt(v4Hex[1], 16);
      const lo = parseInt(v4Hex[2], 16);
      return isPrivateIp(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
    }
    return false;
  }
  return true;
}

export function normalizePublicUrl(raw, base = null) {
  const s = String(raw || '').trim();
  if (!s) return null;
  // Reject non-http explicit schemes (e.g. ftp://, file://, javascript:)
  if (/^[a-z][a-z0-9+.-]*:/i.test(s) && !/^https?:/i.test(s)) return null;
  let u;
  try {
    if (base) {
      u = new URL(s, base);
    } else {
      u = new URL(/^https?:\/\//i.test(s) ? s : 'https://' + s);
    }
  } catch (_e) {
    return null;
  }
  if (!/^https?:$/i.test(u.protocol)) return null;
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!host || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) return null;
  if (net.isIP(host) && isPrivateIp(host)) return null;
  return u.href;
}

async function assertPublicHost(urlStr) {
  const u = new URL(urlStr);
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (net.isIP(host)) {
    if (isPrivateIp(host)) throw new Error('Blocked private IP target');
    return;
  }
  const addrs = await dns.lookup(host, { all: true });
  if (!addrs || addrs.length === 0) throw new Error('DNS resolution failed');
  for (const rec of addrs) {
    if (isPrivateIp(rec.address)) {
      throw new Error('Blocked private DNS target');
    }
  }
}

async function readBoundedText(resp, maxBytes = MAX_BODY_BYTES) {
  if (!resp.body || typeof resp.body.getReader !== 'function') {
    const txt = await resp.text();
    return txt.slice(0, maxBytes);
  }
  const reader = resp.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      if (total + value.byteLength > maxBytes) {
        const slice = value.subarray(0, Math.max(0, maxBytes - total));
        if (slice.byteLength > 0) chunks.push(slice);
        await reader.cancel();
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    try { reader.releaseLock(); } catch (_e) {}
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(Buffer.concat(chunks.map((c) => Buffer.from(c))));
}

async function safeFetch(initialUrl, { method = 'GET', timeoutMs = 12000, maxBytes = MAX_BODY_BYTES } = {}) {
  let current = normalizePublicUrl(initialUrl);
  if (!current) throw new Error('Invalid or blocked URL');

  const deadline = Date.now() + timeoutMs;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    await assertPublicHost(current);
    const remaining = Math.max(1000, deadline - Date.now());
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), remaining);
    let resp;
    try {
      resp = await fetch(current, {
        method,
        redirect: 'manual',
        signal: ctrl.signal,
        headers: { 'User-Agent': USER_AGENT, Accept: 'text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8' },
      });
    } finally {
      clearTimeout(timer);
    }

    if (resp.status >= 300 && resp.status < 400) {
      const loc = resp.headers.get('location');
      if (!loc) return { resp, finalUrl: current, text: '' };
      const nextUrl = normalizePublicUrl(loc, current);
      if (!nextUrl) throw new Error('Blocked redirect target');
      current = nextUrl;
      continue;
    }

    const text = method === 'HEAD' ? '' : await readBoundedText(resp, maxBytes);
    return { resp, finalUrl: current, text };
  }
  throw new Error('Too many redirects');
}

// ---------------------------------------------------------------------------
// 1. Reversible PII Redaction (VeilMark Core — Collision-Proof Single-Pass)
// ---------------------------------------------------------------------------
function luhnValid(digits) {
  const clean = digits.replace(/\D/g, '');
  if (clean.length < 13 || clean.length > 19) return false;
  let sum = 0;
  let alt = false;
  for (let i = clean.length - 1; i >= 0; i--) {
    let n = parseInt(clean[i], 10);
    if (alt) { n *= 2; if (n > 9) n -= 9; }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

export function redactPii({ text = '', customTerms = [] } = {}) {
  const src = String(text || '');
  const vault = {};
  const counts = {};
  const valueToToken = new Map();
  // Use private-use sentinel markers while masking so subsequent regexes NEVER corrupt prior tokens
  const SENT_OPEN = '\uE000';
  const SENT_CLOSE = '\uE001';
  const sentToToken = new Map();
  let seq = 0;

  const maskValue = (type, match) => {
    const key = type + ':' + match;
    let tok = valueToToken.get(key);
    if (!tok) {
      counts[type] = (counts[type] || 0) + 1;
      tok = `[${type}_${counts[type]}]`;
      valueToToken.set(key, tok);
      vault[tok] = match;
    }
    const marker = `${SENT_OPEN}${++seq}${SENT_CLOSE}`;
    sentToToken.set(marker, tok);
    return marker;
  };

  // Replace only outside already-masked sentinel segments
  const replaceUnmasked = (input, regex, replacer) => {
    const parts = input.split(/(\uE000\d+\uE001)/g);
    return parts.map((seg) => {
      if (seg.startsWith(SENT_OPEN) && seg.endsWith(SENT_CLOSE)) return seg;
      return seg.replace(regex, replacer);
    }).join('');
  };

  let out = src;
  // Built-in structured secrets/PII FIRST so custom terms cannot slice emails/keys in half
  out = replaceUnmasked(out, /\b(sk-[A-Za-z0-9_-]{20,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,})\b/g, (m) => maskValue('API_KEY', m));
  out = replaceUnmasked(out, /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, (m) => maskValue('EMAIL', m));
  out = replaceUnmasked(out, /\b\d{3}-\d{2}-\d{4}\b/g, (m) => maskValue('SSN', m));
  out = replaceUnmasked(out, /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g, (m) => maskValue('IBAN', m));
  out = replaceUnmasked(out, /\b(?:\d[ -]*?){13,19}\b/g, (m) => (luhnValid(m) ? maskValue('CARD', m) : m));
  out = replaceUnmasked(out, /(?<!\w)(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\w)/g, (m) => maskValue('PHONE', m));

  // Custom terms AFTER built-ins, only on unmasked segments
  const terms = Array.isArray(customTerms)
    ? customTerms.map((t) => String(t || '').trim()).filter(Boolean).sort((a, b) => b.length - a.length)
    : [];
  for (const term of terms) {
    const esc = term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    out = replaceUnmasked(out, new RegExp(esc, 'gi'), (m) => maskValue('CUSTOM', m));
  }

  // Final pass: expand sentinels to readable [TYPE_N] tokens
  out = out.replace(/\uE000\d+\uE001/g, (m) => sentToToken.get(m) || m);

  return {
    redactedText: out,
    redactionsCount: Object.keys(vault).length,
    countsByType: counts,
    vault,
  };
}

export function restorePii({ text = '', vault = {} } = {}) {
  const src = String(text || '');
  const entries = Object.entries(vault || {}).filter(([k]) => k.length > 0);
  if (entries.length === 0) return { restoredText: src, tokensRestored: 0 };
  // Single-pass alternation regex prevents chained substitutions
  const sortedKeys = entries.map(([k]) => k).sort((a, b) => b.length - a.length);
  const re = new RegExp(sortedKeys.map((k) => k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|'), 'g');
  let restored = 0;
  const out = src.replace(re, (m) => {
    restored += 1;
    return String(vault[m]);
  });
  return { restoredText: out, tokensRestored: restored };
}

// ---------------------------------------------------------------------------
// 2. Payment & Marketplace Fee Calculator (Forward + Penny-Exact Reverse)
// ---------------------------------------------------------------------------
const MAX_AMOUNT = 1000000000;

export const FEE_PRESETS = {
  stripe_us:        { label: 'Stripe US Domestic',          pct: 0.029,  fixed: 0.30, capPct: 0,    capMax: 0 },
  stripe_intl:      { label: 'Stripe International Card',   pct: 0.044,  fixed: 0.30, capPct: 0,    capMax: 0 },
  paypal_std:       { label: 'PayPal US Wallet/Checkout',   pct: 0.0349, fixed: 0.49, capPct: 0,    capMax: 0 },
  paypal_cards:     { label: 'PayPal US Credit/Debit Card', pct: 0.0299, fixed: 0.49, capPct: 0,    capMax: 0 },
  paypal_intl:      { label: 'PayPal International Goods',  pct: 0.0499, fixed: 0.49, capPct: 0,    capMax: 0 },
  etsy_us:          { label: 'Etsy US Seller',              pct: 0.095,  fixed: 0.45, capPct: 0,    capMax: 0 },
  etsy_offsite:     { label: 'Etsy US + 15% Offsite Ad',    pct: 0.095,  fixed: 0.45, capPct: 0.15, capMax: 100 },
  shopify_basic:    { label: 'Shopify Payments Basic',      pct: 0.029,  fixed: 0.30, capPct: 0,    capMax: 0 },
  shopify_adv:      { label: 'Shopify Payments Advanced',   pct: 0.025,  fixed: 0.30, capPct: 0,    capMax: 0 },
  gumroad_direct:   { label: 'Gumroad Direct (+card)',      pct: 0.129,  fixed: 0.80, capPct: 0,    capMax: 0 },
  gumroad_discover: { label: 'Gumroad Discover (+card)',    pct: 0.329,  fixed: 0.80, capPct: 0,    capMax: 0 },
};

const roundCents = (n) => Math.sign(n) * Math.round((Math.abs(n) + 1e-9) * 100) / 100;
const calcFee = (gross, rate) => {
  const base = gross * rate.pct + rate.fixed;
  const extra = rate.capPct > 0 ? Math.min(rate.capMax, gross * rate.capPct) : 0;
  return roundCents(base + extra);
};

export function calcPaymentFees({ platform = 'stripe_us', amount, mode = 'forward', cogs = 0, customPct, customFixed } = {}) {
  if (amount === undefined || amount === null || !Number.isFinite(Number(amount))) {
    throw new Error('Invalid parameter: amount must be a finite number');
  }
  if (mode !== 'forward' && mode !== 'reverse') {
    throw new Error('Invalid parameter: mode must be "forward" or "reverse"');
  }
  if (platform !== 'custom' && !FEE_PRESETS[platform]) {
    throw new Error(`Invalid parameter: unknown platform "${platform}"`);
  }
  const amt = Math.min(MAX_AMOUNT, Math.max(0, Number(amount)));
  const cost = Math.min(MAX_AMOUNT, Math.max(0, Number(cogs) || 0));
  const rate = platform === 'custom'
    ? { label: 'Custom Rate', pct: Math.min(0.95, Math.max(0, (Number(customPct) || 0) / 100)), fixed: Math.min(MAX_AMOUNT, Math.max(0, Number(customFixed) || 0)), capPct: 0, capMax: 0 }
    : FEE_PRESETS[platform];

  if (amt <= 0) {
    return { platform: rate.label, mode, gross: 0, fee: 0, net: 0, profitAfterCogs: roundCents(-cost), effectiveFeePct: 0 };
  }
  if (mode === 'reverse') {
    const targetNet = roundCents(amt);
    let gross;
    if (rate.capPct > 0) {
      const gUncapped = (targetNet + rate.fixed) / (1 - (rate.pct + rate.capPct));
      gross = gUncapped * rate.capPct <= rate.capMax
        ? roundCents(gUncapped)
        : roundCents((targetNet + rate.fixed + rate.capMax) / (1 - rate.pct));
    } else {
      gross = roundCents((targetNet + rate.fixed) / (1 - rate.pct));
    }
    let fee = calcFee(gross, rate);
    let guard = 0;
    while (roundCents(gross - fee) < targetNet && guard++ < 200) {
      gross = roundCents(gross + 0.01);
      fee = calcFee(gross, rate);
    }
    guard = 0;
    while (gross > 0.01 && guard++ < 200) {
      const pg = roundCents(gross - 0.01);
      if (pg === gross) break;
      const pf = calcFee(pg, rate);
      if (roundCents(pg - pf) >= targetNet) { gross = pg; fee = pf; } else break;
    }
    const net = roundCents(gross - fee);
    return { platform: rate.label, mode: 'reverse', targetNet, gross, fee, net, profitAfterCogs: roundCents(net - cost), effectiveFeePct: roundCents((fee / gross) * 100) };
  }
  const gross = roundCents(amt);
  const fee = calcFee(gross, rate);
  const net = roundCents(gross - fee);
  return { platform: rate.label, mode: 'forward', gross, fee, net, profitAfterCogs: roundCents(net - cost), effectiveFeePct: roundCents((fee / gross) * 100) };
}

// ---------------------------------------------------------------------------
// 3. HTML, Robots.txt & JSON-LD Parsing Helpers (Exact Boundary Matching)
// ---------------------------------------------------------------------------
function getAttr(tagHtml, attrName) {
  const re = new RegExp(`(?:^|\\s)${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i');
  const m = tagHtml.match(re);
  return m ? (m[1] ?? m[2] ?? m[3] ?? '').trim() : '';
}

function hasAttr(tagHtml, attrName) {
  return new RegExp(`(?:^|\\s)${attrName}(?:\\s*=|\\s|/|>)`, 'i').test(tagHtml);
}

function extractMeta(html, attrName, attrVal) {
  const re = /<meta\b[^>]*>/gi;
  let m;
  while ((m = re.exec(html))) {
    const v = getAttr(m[0], attrName);
    if (v.toLowerCase() === attrVal.toLowerCase()) return getAttr(m[0], 'content');
  }
  return '';
}

export function isViewportZoomLocked(viewport) {
  const vp = String(viewport || '');
  if (/(?:^|[,;\s])user-scalable\s*=\s*(no|0)\b/i.test(vp)) return true;
  const m = vp.match(/(?:^|[,;\s])maximum-scale\s*=\s*([0-9]*\.?[0-9]+)/i);
  if (m) {
    const val = parseFloat(m[1]);
    if (Number.isFinite(val) && val <= 1) return true;
  }
  return false;
}

export function parseRobotsTxt(txt) {
  let disallowAll = false;
  const sitemaps = [];
  if (!txt) return { disallowAll, sitemaps };
  let groupHasStar = false;
  let seenRule = false;
  let groupDisallowRoot = false;
  let groupAllowRoot = false;

  const flushGroup = () => {
    if (groupHasStar && groupDisallowRoot && !groupAllowRoot) disallowAll = true;
    groupHasStar = false;
    seenRule = false;
    groupDisallowRoot = false;
    groupAllowRoot = false;
  };

  for (const raw of txt.split(/\r?\n/)) {
    if (!raw.trim()) { flushGroup(); continue; }
    const line = raw.split('#')[0].trim();
    if (!line) continue;
    const ua = line.match(/^user-agent\s*:\s*(.+)$/i);
    if (ua) {
      if (seenRule) flushGroup();
      if (ua[1].trim() === '*') groupHasStar = true;
      continue;
    }
    const sm = line.match(/^sitemap\s*:\s*(.+)$/i);
    if (sm) {
      const v = sm[1].trim();
      if (v && sitemaps.length < 15 && !sitemaps.includes(v)) sitemaps.push(v);
      continue;
    }
    const dir = line.match(/^(disallow|allow)\s*:\s*(.*)$/i);
    if (dir) {
      seenRule = true;
      if (groupHasStar && dir[2].trim() === '/') {
        if (dir[1].toLowerCase() === 'disallow') groupDisallowRoot = true;
        if (dir[1].toLowerCase() === 'allow') groupAllowRoot = true;
      }
    }
  }
  flushGroup();
  return { disallowAll, sitemaps };
}

function parseJsonLdBlocks(html) {
  const blocks = [];
  let errors = 0;
  const ldRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = ldRe.exec(html))) {
    if (getAttr(m[1], 'type').toLowerCase().split(';')[0].trim() !== 'application/ld+json') continue;
    const raw = m[2].trim();
    if (!raw) continue;
    try {
      blocks.push(JSON.parse(raw));
    } catch (_e) {
      errors += 1;
    }
  }
  return { blocks, errors };
}

const isNonEmptyObj = (v) => v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length > 0;

// ---------------------------------------------------------------------------
// 4. Live SEO, Open Graph & Robots.txt Auditor
// ---------------------------------------------------------------------------
export async function auditSeoMetaRobots({ url: rawUrl, checkRobots = true } = {}) {
  const url = normalizePublicUrl(rawUrl);
  if (!url) return { ok: false, error: 'Invalid or blocked URL' };
  try {
    const { resp, finalUrl, text: html } = await safeFetch(url, { timeoutMs: 12000 });
    const titleM = html.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
    const title = titleM ? titleM[1].replace(/\s+/g, ' ').trim() : '';
    const description = extractMeta(html, 'name', 'description');
    const robotsMeta = extractMeta(html, 'name', 'robots');
    const xRobotsTag = resp.headers.get('x-robots-tag') || '';

    const canonTags = (html.match(/<link\b[^>]*>/gi) || []).filter((t) => getAttr(t, 'rel').toLowerCase() === 'canonical');
    const canonRaw = canonTags[0] ? getAttr(canonTags[0], 'href') : '';
    const canonResolved = normalizePublicUrl(canonRaw, finalUrl);
    let canonicalStatus = 'missing';
    if (canonTags.length > 1) canonicalStatus = 'duplicate';
    else if (canonRaw) canonicalStatus = !canonResolved ? 'invalid' : (canonResolved.split('#')[0] === finalUrl.split('#')[0] ? 'self' : 'mismatch');

    const h1Count = (html.match(/<h1\b[^>]*>/gi) || []).length;
    const ogTitle = extractMeta(html, 'property', 'og:title') || extractMeta(html, 'name', 'og:title');
    const ogDesc = extractMeta(html, 'property', 'og:description') || extractMeta(html, 'name', 'og:description');
    const ogImg = normalizePublicUrl(extractMeta(html, 'property', 'og:image') || extractMeta(html, 'name', 'og:image'), finalUrl);
    const twitterCard = extractMeta(html, 'name', 'twitter:card') || extractMeta(html, 'property', 'twitter:card');

    const { blocks, errors: jsonLdErrors } = parseJsonLdBlocks(html);
    const schemaTypes = [];
    const walk = (n) => {
      if (!n || typeof n !== 'object') return;
      if (Array.isArray(n)) { n.forEach(walk); return; }
      if (n['@type']) (Array.isArray(n['@type']) ? n['@type'] : [n['@type']]).forEach((x) => { if (typeof x === 'string' && !schemaTypes.includes(x)) schemaTypes.push(x); });
      if (n['@graph']) walk(n['@graph']);
    };
    blocks.forEach(walk);

    let originInfo = null;
    if (checkRobots) {
      const origin = new URL(finalUrl).origin;
      originInfo = { robotsStatus: null, robotsDisallowAll: false, sitemapsInRobots: [], sitemapXmlStatus: null };
      try {
        const r1 = await safeFetch(origin + '/robots.txt', { timeoutMs: 6000, maxBytes: 256 * 1024 });
        originInfo.robotsStatus = r1.resp.status;
        if (r1.resp.ok) {
          const p = parseRobotsTxt(r1.text);
          originInfo.robotsDisallowAll = p.disallowAll;
          originInfo.sitemapsInRobots = p.sitemaps;
        }
      } catch (_e) {}
      try {
        const r2 = await safeFetch(origin + '/sitemap.xml', { method: 'HEAD', timeoutMs: 6000 });
        originInfo.sitemapXmlStatus = r2.resp.status;
      } catch (_e) {}
    }

    const noindex = /noindex/i.test(robotsMeta) || /noindex/i.test(xRobotsTag);
    const issues = [];
    let score = 100;
    if (!title) { score -= 20; issues.push('Missing <title>'); }
    else if (title.length < 25 || title.length > 65) { score -= 6; issues.push(`Title length ${title.length} chars`); }
    if (!description) { score -= 15; issues.push('Missing meta description'); }
    else if (description.length < 80 || description.length > 165) { score -= 5; issues.push(`Meta description ${description.length} chars`); }
    if (canonicalStatus !== 'self') { score -= canonicalStatus === 'mismatch' ? 4 : 10; issues.push(`Canonical: ${canonicalStatus}`); }
    if (h1Count === 0) { score -= 10; issues.push('No <h1> found'); }
    if (noindex) { score -= 25; issues.push('Blocked by noindex'); }
    if (originInfo?.robotsDisallowAll) { score -= 25; issues.push('robots.txt Disallow: /'); }
    if (!ogTitle || !ogDesc || !ogImg) { score -= 10; issues.push('Incomplete Open Graph tags'); }
    if (!twitterCard) { score -= 4; issues.push('Missing twitter:card'); }
    if (jsonLdErrors > 0) { score -= 8; issues.push(`${jsonLdErrors} malformed JSON-LD block(s)`); }

    return {
      ok: resp.ok, httpStatus: resp.status, finalUrl, seoScore: Math.max(0, score), issues,
      title, description, canonical: canonResolved || canonRaw || null, canonicalStatus,
      h1Count, noindex, openGraph: { title: ogTitle || null, description: ogDesc || null, image: ogImg, twitterCard: twitterCard || null },
      schemaTypes, jsonLdErrors, originRobotsAndSitemap: originInfo,
    };
  } catch (err) {
    return { ok: false, url, error: err?.message || String(err) };
  }
}

// ---------------------------------------------------------------------------
// 5. Shopify GMC Schema, EU EAA & Mobile LCP Quick Auditor (Real JSON-LD Parsing)
// ---------------------------------------------------------------------------
export async function auditShopifyStore({ url: rawUrl } = {}) {
  const url = normalizePublicUrl(rawUrl);
  if (!url) return { ok: false, error: 'Invalid or blocked URL' };
  try {
    const { resp, finalUrl, text: html } = await safeFetch(url, { timeoutMs: 12000 });
    const isShopify = /cdn\.shopify\.com|Shopify\.theme|shopify-section/i.test(html);

    const { blocks, errors: jsonLdErrors } = parseJsonLdBlocks(html);
    let hasReturnPolicy = false;
    let hasShippingDetails = false;
    let hasProduct = false;
    const walkLd = (node) => {
      if (!node || typeof node !== 'object') return;
      if (Array.isArray(node)) { node.forEach(walkLd); return; }
      const types = Array.isArray(node['@type']) ? node['@type'] : (node['@type'] ? [node['@type']] : []);
      if (types.includes('Product') || types.includes('ProductGroup')) hasProduct = true;
      if (types.includes('MerchantReturnPolicy')) hasReturnPolicy = true;
      if (types.includes('OfferShippingDetails')) hasShippingDetails = true;
      if (isNonEmptyObj(node.hasMerchantReturnPolicy) || (Array.isArray(node.hasMerchantReturnPolicy) && node.hasMerchantReturnPolicy.some(isNonEmptyObj))) hasReturnPolicy = true;
      if (isNonEmptyObj(node.shippingDetails) || (Array.isArray(node.shippingDetails) && node.shippingDetails.some(isNonEmptyObj))) hasShippingDetails = true;
      Object.values(node).forEach((v) => { if (v && typeof v === 'object') walkLd(v); });
    };
    blocks.forEach(walkLd);

    const viewport = extractMeta(html, 'name', 'viewport');
    const zoomLocked = isViewportZoomLocked(viewport);
    const htmlTagM = html.match(/<html\b[^>]*>/i);
    const hasLang = Boolean(htmlTagM && getAttr(htmlTagM[0], 'lang'));

    const scriptTags = html.match(/<script\b[^>]*>/gi) || [];
    const hasOverlay = scriptTags.some((t) => /accessibe|userway|audioeye|equalweb|acsbapp/i.test(getAttr(t, 'src')));

    const imgs = html.match(/<img\b[^>]*>/gi) || [];
    const missingAltImgs = imgs.filter((t) => !hasAttr(t, 'alt')).length;
    const lazyHeroSuspected = imgs.slice(0, 3).some((t) => getAttr(t, 'loading').toLowerCase() === 'lazy');
    const hasFetchPriorityHigh = imgs.some((t) => getAttr(t, 'fetchpriority').toLowerCase() === 'high');

    const issues = [];
    if (!hasLang) issues.push('WCAG 3.1.1: Missing <html lang>');
    if (zoomLocked) issues.push('WCAG 1.4.4: Viewport locks pinch-to-zoom');
    if (missingAltImgs > 0) issues.push(`WCAG 1.1.1: ${missingAltImgs}/${imgs.length} images missing alt`);
    if (hasOverlay) issues.push('EU EAA Risk: Third-party JS accessibility overlay script detected');
    if (jsonLdErrors > 0) issues.push(`GMC Schema: ${jsonLdErrors} malformed JSON-LD block(s)`);
    if (!hasReturnPolicy) issues.push('GMC Schema: Missing MerchantReturnPolicy JSON-LD');
    if (!hasShippingDetails) issues.push('GMC Schema: Missing OfferShippingDetails JSON-LD');
    if (lazyHeroSuspected) issues.push('Mobile LCP: Above-the-fold hero image uses loading="lazy"');
    if (!hasFetchPriorityHigh) issues.push('Mobile LCP: No fetchpriority="high" image detected');

    return {
      ok: resp.ok, httpStatus: resp.status, finalUrl, isShopify,
      issuesCount: issues.length, issues,
      checks: { hasLang, zoomLocked, missingAltImgs, totalImgs: imgs.length, hasOverlay, hasProduct, hasReturnPolicy, hasShippingDetails, jsonLdErrors, lazyHeroSuspected, hasFetchPriorityHigh },
      remediationKits: 'https://matiascorrea2024-star.github.io/lumastudio-seo-tools/',
    };
  } catch (err) {
    return { ok: false, url, error: err?.message || String(err) };
  }
}
