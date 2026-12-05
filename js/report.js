/* ClauseGuard — risk scoring and audit exports.
 * Pure functions with no DOM access, so they are unit-tested directly (see tests/tests.js).
 */
window.ClauseGuard = window.ClauseGuard || {};
(function (CG) {
  'use strict';

  /** Points deducted from the 100-point compliance score per finding, by severity. */
  const SCORE_PENALTY = Object.freeze({ High: 12, Medium: 6, Low: 2 });

  /** Number of High findings at which the overall risk becomes Critical. */
  const CRITICAL_HIGH_COUNT = 3;

  /**
   * Count findings by severity.
   * @param {Finding[]} findings
   * @returns {SeverityCounts}
   */
  function countBySeverity(findings) {
    const counts = { High: 0, Medium: 0, Low: 0 };
    findings.forEach((f) => { counts[f.severity] += 1; });
    return counts;
  }

  /**
   * Compliance score: 100 minus a fixed penalty per finding, floored at 0.
   * @param {SeverityCounts} counts
   * @returns {number}
   */
  function complianceScore(counts) {
    const penalty = Object.keys(SCORE_PENALTY).reduce((sum, sev) => sum + counts[sev] * SCORE_PENALTY[sev], 0);
    return Math.max(0, 100 - penalty);
  }

  /**
   * Overall contract risk: Critical when there are many High findings or any High-severity hidden attack.
   * @param {SeverityCounts} counts
   * @param {Threat[]} threats
   * @returns {'Critical'|'High'|'Medium'|'Low'|'Compliant'}
   */
  function overallRisk(counts, threats) {
    const highThreats = threats.filter((t) => t.severity === 'High').length;
    if (counts.High >= CRITICAL_HIGH_COUNT || highThreats > 0) return 'Critical';
    if (counts.High) return 'High';
    if (counts.Medium) return 'Medium';
    return counts.Low ? 'Low' : 'Compliant';
  }

  /**
   * Replacement language for a finding: Gemini's tailored draft when present, otherwise the playbook standard.
   * @param {Finding} finding
   * @returns {string}
   */
  function replacementFor(finding) {
    return (finding.llm && finding.llm.replacement) || finding.replacement;
  }

  /**
   * Machine-readable audit log. Integrity hashes are added by the caller (hashing is async).
   * @param {AuditResult} r
   * @param {{version: string, customPlaybook: (string|null)}} meta
   * @returns {object}
   */
  function buildAuditLog(r, meta) {
    const llm = r.llm ? {
      model: r.llm.model,
      latencyMs: r.llm.latencyMs,
      promptNonce: r.llm.nonce,
      usage: r.llm.usage,
      injectionAttemptsRecognised: r.llm.injectionAttempts
    } : null;
    return {
      tool: 'ClauseGuard',
      version: meta.version,
      runId: r.runId,
      startedAt: r.startedAt,
      finishedAt: r.finishedAt,
      input: { name: r.src.name, format: r.src.format, sha256Raw: r.hashes.raw, sha256Sanitised: r.hashes.sanitised, visibleChars: r.san.stats.visibleChars },
      playbook: { name: r.playbook.name, version: r.playbook.version, sha256: r.hashes.playbook, custom: meta.customPlaybook },
      engines: { deterministic: `rules@${meta.version}`, llm, llmError: r.llmError },
      pipeline: r.timeline,
      security: r.san.threats,
      guardrailAlerts: r.guardNotes,
      findings: r.findings.map((f) => ({
        id: f.id,
        policyId: f.policyId,
        policy: f.policyTitle,
        severity: f.severity,
        clauseId: f.clauseId,
        relatedClauses: f.relatedClauses,
        evidence: f.quote,
        evidenceVerified: f.verified,
        violation: f.violation,
        reasoningTrail: f.trail,
        geminiReasoning: f.llm ? f.llm.trail : null,
        replacementLanguage: replacementFor(f),
        sources: f.sources,
        confidence: Number(f.confidence.toFixed(2)),
        notes: f.notes
      })),
      coverage: r.rules.coverage
    };
  }

  /**
   * Human-readable Markdown report, suitable for sharing with legal and procurement.
   * @param {AuditResult} r
   * @returns {string}
   */
  function buildMarkdownReport(r) {
    const counts = countBySeverity(r.findings);
    const engine = r.llm ? `Deterministic guardrail + ${r.llm.model}` : 'Deterministic guardrail';
    const lines = [
      `# ClauseGuard Compliance Audit — ${r.src.name}`,
      '',
      `- **Run:** ${r.runId} · ${r.finishedAt}`,
      `- **Playbook:** ${r.playbook.name} v${r.playbook.version}`,
      `- **Engine:** ${engine}`,
      `- **Overall risk:** ${overallRisk(counts, r.san.threats)} (score ${complianceScore(counts)}/100) — High ${counts.High} · Medium ${counts.Medium} · Low ${counts.Low}`,
      `- **Contract SHA-256 (sanitised):** \`${r.hashes.sanitised}\``,
      ''
    ];
    if (r.llm && r.llm.summary) lines.push('## Executive summary', '', r.llm.summary, '');

    lines.push('## Adversarial content neutralised', '');
    if (!r.san.threats.length) lines.push('None detected.', '');
    r.san.threats.forEach((t) => {
      lines.push(`- **${t.id} [${t.severity}] ${t.title}** — ${t.reason}${t.text ? `: "${t.text}"` : ''} → ${t.action}`);
    });

    lines.push('', '## Findings', '');
    r.findings.forEach((f) => {
      const where = f.clauseId === 'MISSING' ? 'Missing provision' : `Clause ${f.clauseId}`;
      lines.push(`### ${f.id} · [${f.severity}] ${f.policyId} ${f.policyTitle} — ${where}`, '');
      if (f.quote) lines.push(`> ${f.quote}`, '');
      lines.push(`**Violation:** ${f.violation}`, '', '**Reasoning trail:**', '');
      f.trail.forEach((step, i) => lines.push(`${i + 1}. ${step}`));
      lines.push(
        '',
        `**Compliant replacement:** ${replacementFor(f)}`,
        '',
        `*Sources: ${f.sources.join(' + ')} · evidence ${f.verified ? 'verified' : 'UNVERIFIED'} · confidence ${f.confidence.toFixed(2)}*`,
        ''
      );
    });
    return lines.join('\n');
  }

  CG.report = { SCORE_PENALTY, CRITICAL_HIGH_COUNT, countBySeverity, complianceScore, overallRisk, replacementFor, buildAuditLog, buildMarkdownReport };
})(window.ClauseGuard);
