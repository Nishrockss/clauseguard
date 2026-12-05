/* ClauseGuard — shared utilities (no dependencies).
 *
 * Module layout (classic scripts sharing the window.ClauseGuard namespace, loaded in this order):
 *   util → sanitizer → parser → playbook → engine → gemini → report → samples → app
 *
 * Shared data types (JSDoc):
 * @typedef {'High'|'Medium'|'Low'} Severity
 * @typedef {{High: number, Medium: number, Low: number}} SeverityCounts
 * @typedef {{id: string, section: string, title: string, text: string, index: number, refs: string[], isDefinition: boolean}} Clause
 * @typedef {{type: ('definition'|'override'|'subject-to'|'crossref'|'section-ref'|'playbook'), clauseId: string, text: string, term?: string, label?: string}} Hop
 * @typedef {{id: string, kind: string, severity: Severity, title: string, reason: string, text: string, patterns: string[], action: string}} Threat
 * @typedef {{id: string, policyId: string, policyTitle: string, severity: Severity, clauseId: string, quote: string,
 *            violation: string, trail: string[], relatedClauses: string[], replacement: string, sources: string[],
 *            confidence: number, verified: boolean, notes: string[], llm?: object}} Finding
 * @typedef {{runId: string, startedAt: string, finishedAt: string, src: object, san: object, doc: object, rules: object,
 *            llm: (object|null), llmError: (string|null), findings: Finding[], guardNotes: string[], playbook: object,
 *            timeline: object[], hashes: {raw: string, sanitised: string, playbook: string}}} AuditResult
 */
window.ClauseGuard = window.ClauseGuard || {};
(function (CG) {
  'use strict';

  const NUM_WORDS = {
    one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10,
    eleven: 11, twelve: 12, thirteen: 13, fourteen: 14, fifteen: 15, sixteen: 16, eighteen: 18,
    twenty: 20, 'twenty-one': 21, 'twenty-four': 24, thirty: 30, 'thirty-six': 36, forty: 40,
    'forty-five': 45, 'forty-eight': 48, fifty: 50, sixty: 60, 'seventy-two': 72, ninety: 90,
    'one hundred twenty': 120, hundred: 100
  };
  const UNIT_HOURS = { hour: 1, day: 24, week: 168, month: 730, year: 8760 };
  const DUR_RE = /\b(?:([a-z]+(?:-[a-z]+)?)\s*\((\d{1,4})\)|(\d{1,4})|([a-z]+(?:-[a-z]+)?))\s+(?:business\s+|calendar\s+|working\s+)?(hour|day|week|month|year)s?\b/gi;

  /** Extract every duration ("thirty (30) days", "72 hours", "one (1) year") from text. */
  function durations(text) {
    const out = [];
    if (!text) return out;
    DUR_RE.lastIndex = 0;
    let m;
    while ((m = DUR_RE.exec(text)) !== null) {
      let value = null;
      if (m[2]) value = parseInt(m[2], 10);
      else if (m[3]) value = parseInt(m[3], 10);
      else if (m[4]) value = NUM_WORDS[m[4].toLowerCase()] ?? null;
      if (value === null || Number.isNaN(value)) continue;
      const unit = m[5].toLowerCase();
      out.push({ value, unit, hours: value * UNIT_HOURS[unit], raw: m[0].trim(), index: m.index });
    }
    return out;
  }

  /** Interest rate expressed per month (converts "per annum" rates). */
  function percentPerMonth(text) {
    const m = /(\d+(?:\.\d+)?)\s*%\s*(?:per|a|each)\s*(month|annum|year)/i.exec(text || '');
    if (!m) return null;
    const v = parseFloat(m[1]);
    return { raw: m[0], perMonth: /month/i.test(m[2]) ? v : v / 12 };
  }

  function normalize(s) {
    return String(s || '')
      .toLowerCase()
      .replace(/[‘’]/g, "'")
      .replace(/[“”]/g, '"')
      .replace(/[^a-z0-9%'"]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
  }

  function snippet(s, n) {
    const max = n || 240;
    const t = String(s || '').replace(/\s+/g, ' ').trim();
    return t.length > max ? t.slice(0, max - 1) + '…' : t;
  }

  function escapeHtml(s) {
    return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function escapeRegExp(s) {
    return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  async function sha256(text) {
    if (!(window.crypto && crypto.subtle)) return 'unavailable';
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(text)));
    return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  function randomId(len) {
    const a = new Uint8Array(len || 8);
    crypto.getRandomValues(a);
    return Array.from(a).map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  const SEVERITY_RANK = { High: 3, Medium: 2, Low: 1 };
  function maxSeverity(a, b) {
    return (SEVERITY_RANK[a] || 0) >= (SEVERITY_RANK[b] || 0) ? a : b;
  }

  CG.util = { durations, percentPerMonth, normalize, snippet, escapeHtml, escapeRegExp, sha256, randomId, SEVERITY_RANK, maxSeverity, UNIT_HOURS };
})(window.ClauseGuard);
