import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
  redactPii, restorePii, calcPaymentFees,
  parseRobotsTxt, isViewportZoomLocked, normalizePublicUrl, isPrivateIp,
  parseRobotsForAiBots, normalizeDomainOnly,
} from '../src/tools.js';

// 1. PII Redaction & Collision-Proof Restoration (incl. tricky customTerms & emails)
const sample = 'Contact Jane Doe at test@acme.com, Johnathan owes 1 dollar, SSN 123-45-6789, key sk_live_abcdefghijklmnopqrstuv.';
const red = redactPii({ text: sample, customTerms: ['Jane Doe', 'Johnathan', '1', 'test'] });
assert.ok(!red.redactedText.includes('test@acme.com'), 'email must stay fully masked even when custom term matches local-part');
assert.ok(!red.redactedText.includes('[CUSTOM_[CUSTOM'), 'custom term must never corrupt generated tokens');
const rest = restorePii({ text: red.redactedText, vault: red.vault });
assert.equal(rest.restoredText, sample);

// Chained substitution test in restorePii
const chained = restorePii({ text: '[A] and [B]', vault: { '[A]': '[B]', '[B]': 'REAL_B' } });
assert.equal(chained.restoredText, '[B] and REAL_B');

// 2. Payment Fee Forward, Reverse & Validation
const etsy1000 = calcPaymentFees({ platform: 'etsy_offsite', amount: 1000, mode: 'forward' });
assert.equal(etsy1000.fee, 195.45);
assert.equal(etsy1000.effectiveFeePct, 19.55);
const stripeRev = calcPaymentFees({ platform: 'stripe_us', amount: 1000, mode: 'reverse' });
assert.equal(stripeRev.gross, 1030.17);
assert.equal(stripeRev.net, 1000);
assert.throws(() => calcPaymentFees({ platform: 'unknown_x', amount: 10 }), /unknown platform/i);
assert.throws(() => calcPaymentFees({ platform: 'stripe_us' }), /amount/i);

// 3. SSRF & URL Guards (IPv4, IPv6 [::1], IPv4-mapped, ULA, CGNAT, non-http schemes)
assert.equal(normalizePublicUrl('http://[::1]:8080/'), null);
assert.equal(normalizePublicUrl('http://127.0.0.1/'), null);
assert.equal(normalizePublicUrl('http://169.254.169.254/latest/meta-data/'), null);
assert.equal(normalizePublicUrl('http://[::ffff:7f00:1]/'), null);
assert.equal(normalizePublicUrl('http://100.64.0.1/'), null);
assert.equal(normalizePublicUrl('ftp://example.com/file'), null);
assert.equal(normalizePublicUrl('https://example.com/ok'), 'https://example.com/ok');
assert.equal(isPrivateIp('fd12:3456:789a::1'), true);

// 4. Viewport maximum-scale numeric check
assert.equal(isViewportZoomLocked('width=device-width, initial-scale=1, maximum-scale=1.5'), false);
assert.equal(isViewportZoomLocked('width=device-width, maximum-scale=1.0'), true);
assert.equal(isViewportZoomLocked('width=device-width, user-scalable=no'), true);

// 5. RFC-9309 robots.txt with Allow: / override & comments
assert.equal(parseRobotsTxt('User-agent: *\n# block\nDisallow:/\n').disallowAll, true);
assert.equal(parseRobotsTxt('User-agent: *\nDisallow: /\nAllow: /\n').disallowAll, false);

const pkgRoot = new URL('..', import.meta.url);
// 6. MCP stdio null / malformed JSON resilience (must NEVER crash)
const outNull = execFileSync('node', ['src/server.js'], { cwd: pkgRoot, input: 'null\n{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"nope"}}\n', encoding: 'utf8' });
const lines = outNull.trim().split('\n').map((l) => JSON.parse(l));
assert.equal(lines[0].error.code, -32600);
assert.equal(lines[1].error.code, -32602);

// 7. v1.1.0 GEO AI-bot robots.txt parser, DNS domain normalizer & 8-tool manifest
const botPol = parseRobotsForAiBots('User-agent: GPTBot\nDisallow: /\nUser-agent: OAI-SearchBot\nAllow: /\nUser-agent: *\nAllow: /\n');
assert.equal(botPol.GPTBot, 'blocked');
assert.equal(botPol['OAI-SearchBot'], 'allowed');
assert.equal(botPol.PerplexityBot, 'allowed');
assert.equal(normalizeDomainOnly('alice@Example.COM'), 'example.com');
assert.equal(normalizeDomainOnly('http://localhost:3000'), null);
assert.equal(normalizeDomainOnly('127.0.0.1'), null);
const listOut = execFileSync('node', ['src/server.js'], { cwd: pkgRoot, input: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n', encoding: 'utf8' });
assert.equal(JSON.parse(listOut.trim()).result.tools.length, 8);

console.log('ALL HARDENED LUMASTUDIO-MCP-SUITE v1.1.0 TESTS PASSED (100%)');
