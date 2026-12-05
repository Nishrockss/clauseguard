/* ClauseGuard — deterministic compliance engine.
 * Independent of any LLM: it can never be prompt-injected, and acts as a guardrail that Gemini's output is reconciled against.
 */
window.ClauseGuard = window.ClauseGuard || {};
(function (CG) {
  'use strict';
  const { snippet, SEVERITY_RANK, maxSeverity } = CG.util;
  const { buildContext } = CG.parser;

  const hopLabel = {
    definition: (h) => h.label || `Resolved defined term "${h.term}" → Clause ${h.clauseId}${h.via ? ` (nested inside "${h.via}")` : ''}: "${snippet(h.text, 160)}"`,
    override: (h) => `Followed override → Clause ${h.clauseId} controls this clause: "${snippet(h.text, 160)}"`,
    'subject-to': (h) => `Followed "subject to" reference → Clause ${h.clauseId}: "${snippet(h.text, 160)}"`,
    crossref: (h) => `Followed cross-reference → Clause ${h.clauseId}: "${snippet(h.text, 160)}"`,
    'section-ref': (h) => `Followed section reference → ${h.text}`
  };

  function makeFinding(policy, ctx, issue, n, rubric) {
    const c = ctx.clause;
    const trail = [`Matched Clause ${c.id}${c.title ? ` (${c.title})` : ''} to ${policy.id} ${policy.title}.`];
    (issue.used || []).forEach((h) => trail.push(h.label || (hopLabel[h.type] ? hopLabel[h.type](h) : `Followed reference → Clause ${h.clauseId}`)));
    trail.push(`Compared against ${policy.id}: "${policy.requirement}"`);
    trail.push(`Result: ${issue.finding} → ${issue.severity.toUpperCase()} risk${rubric && rubric[issue.severity] ? ` (rubric: ${rubric[issue.severity]})` : ''}.`);
    return {
      id: `F-${String(n).padStart(2, '0')}`,
      policyId: policy.id, policyTitle: policy.title, category: policy.category, requirement: policy.requirement,
      key: issue.key, severity: issue.severity,
      clauseId: c.id, clauseTitle: c.title || '', clauseIndex: c.index,
      quote: c.text, violation: issue.violation, finding: issue.finding,
      trail, hops: (issue.used || []).map((h) => ({ type: h.type, clauseId: h.clauseId, term: h.term || null })),
      relatedClauses: Array.from(new Set((issue.used || []).map((h) => h.clauseId))),
      linkClauses: Array.from(new Set(ctx.hops.map((h) => h.clauseId))),
      replacement: policy.remedy,
      sources: ['rules'], confidence: 0.9, verified: true, notes: []
    };
  }

  function makeMissing(policy, m, n, rubric) {
    return {
      id: `F-${String(n).padStart(2, '0')}`,
      policyId: policy.id, policyTitle: policy.title, category: policy.category, requirement: policy.requirement,
      key: m.key, severity: m.severity,
      clauseId: 'MISSING', clauseTitle: 'Required provision not found', clauseIndex: 9999,
      quote: '', violation: m.violation, finding: m.finding,
      trail: [`Searched all clauses for a provision satisfying ${policy.id} ${policy.title}.`, m.related && m.related.length ? `Closest related clause(s): ${m.related.join(', ')} — none provide the required protection.` : 'No related clause found.', `Required by ${policy.id}: "${policy.requirement}"`, `Result: ${m.finding} → ${m.severity.toUpperCase()} risk${rubric && rubric[m.severity] ? ` (rubric: ${rubric[m.severity]})` : ''}.`],
      hops: [], relatedClauses: m.related || [], linkClauses: m.related || [],
      replacement: policy.remedy, sources: ['rules'], confidence: 0.85, verified: true, notes: []
    };
  }

  /** Merge findings for the same policy issue that are linked by hops (e.g. 6.3 overridden by 12.3). */
  function mergeLinked(findings) {
    const out = [];
    for (const f of findings) {
      const twin = out.find((o) => o.policyId === f.policyId && o.key === f.key && o.clauseId !== 'MISSING' && f.clauseId !== 'MISSING' &&
        (o.linkClauses.includes(f.clauseId) || f.linkClauses.includes(o.clauseId)));
      if (twin) {
        twin.severity = maxSeverity(twin.severity, f.severity);
        if (!twin.relatedClauses.includes(f.clauseId)) twin.relatedClauses.push(f.clauseId);
        twin.trail.splice(twin.trail.length - 1, 0, `Corroborated independently by Clause ${f.clauseId}: "${snippet(f.quote, 160)}"`);
      } else out.push(f);
    }
    return out;
  }

  function run(doc, playbook) {
    const contexts = doc.clauses.filter((c) => !c.isDefinition && c.id !== 'Preamble').map((c) => buildContext(c, doc));
    let findings = [];
    let n = 0;
    const coverage = [];
    for (const policy of playbook.policies) {
      const matched = [];
      for (const ctx of contexts) {
        if (!policy.topic.test(ctx.clause.text)) continue;
        matched.push(ctx.clause.id);
        for (const issue of policy.check(ctx) || []) findings.push(makeFinding(policy, ctx, issue, ++n, playbook.rubric));
      }
      if (policy.missing) {
        const m = policy.missing(doc);
        if (m) findings.push(makeMissing(policy, m, ++n, playbook.rubric));
      }
      coverage.push({ policyId: policy.id, title: policy.title, clauses: matched });
    }
    findings = mergeLinked(findings);
    // severity first; within a severity, multi-hop findings (the hardest to spot manually) first
    findings.sort((a, b) => (SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]) || (b.relatedClauses.length - a.relatedClauses.length) || (a.clauseIndex - b.clauseIndex));
    const violated = new Set(findings.map((f) => f.policyId));
    coverage.forEach((c) => { c.status = violated.has(c.policyId) ? 'violated' : (c.clauses.length ? 'compliant' : 'not-addressed'); });
    return { findings, coverage, contexts };
  }

  CG.engine = { run, mergeLinked };
})(window.ClauseGuard);
