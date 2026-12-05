/* ClauseGuard — UI controller. All untrusted text is escaped before rendering. */
(function (CG) {
  'use strict';
  const { escapeHtml: esc, snippet, sha256, randomId, maxSeverity } = CG.util;
  const $ = (id) => document.getElementById(id);
  const VERSION = '1.1.0';
  const refLabel = (id) => (String(id).startsWith('PB-') ? `Playbook ${id}` : `Clause ${id}`);

  const state = { source: null, customPlaybook: null, result: null, filter: 'All', running: false };

  /* ---------- inputs ---------- */
  function setSource(src, note) {
    state.source = src;
    $('contract-text').value = src.visibleText;
    $('contract-status').textContent = note || '';
  }

  function loadAdversarial() {
    const s = CG.samples.adversarial;
    const ex = CG.sanitizer.extractFromHtml(s.html);
    setSource(Object.assign(ex, { name: s.name }), `Loaded ${s.name} — the box shows only what a human sees. ${ex.hidden.length} hidden element(s) were captured separately for inspection.`);
  }
  function loadClean() {
    const s = CG.samples.clean;
    setSource({ name: s.name, visibleText: s.text, hidden: [], format: 'text' }, `Loaded ${s.name} (mostly compliant control sample).`);
  }

  async function onContractFile(e) {
    const f = e.target.files[0];
    if (!f) return;
    try {
      const src = await CG.sanitizer.loadFile(f);
      setSource(src, `Loaded ${f.name} (${src.format.toUpperCase()}). ${src.hidden.length} hidden element(s) captured for inspection.`);
    } catch (err) {
      $('contract-status').textContent = `Could not read ${f.name}: ${err.message}`;
    }
    e.target.value = '';
  }

  async function onPlaybookFile(e) {
    const f = e.target.files[0];
    if (!f) return;
    const text = CG.sanitizer.stripInvisible(await f.text());
    state.customPlaybook = { name: f.name, text };
    $('playbook-status').textContent = `Custom playbook "${f.name}" loaded — Gemini will audit against it. The deterministic guardrail continues to enforce the built-in playbook.`;
    e.target.value = '';
  }

  function onPaste() {
    const t = $('contract-text').value;
    if (!state.source || state.source.visibleText !== t) state.source = { name: 'pasted-text', visibleText: t, hidden: [], format: 'text' };
  }

  /* ---------- pipeline ---------- */
  const STEPS = [
    ['sanitize', 'Extract visible text & neutralise hidden / injected content'],
    ['parse', 'Parse clauses, definitions & cross-references'],
    ['rules', 'Deterministic playbook checks (injection-proof guardrail)'],
    ['gemini', 'Gemini multi-hop reasoning'],
    ['reconcile', 'Verify evidence & reconcile findings']
  ];
  function renderSteps(status) {
    $('pipeline').innerHTML = STEPS.map(([id, label]) => {
      const s = status[id] || 'pending';
      const icon = { pending: '○', running: '◔', done: '●', skipped: '–', error: '✕' }[s];
      return `<li class="step step-${s}"><span class="step-icon" aria-hidden="true">${icon}</span><span>${esc(label)}</span><span class="sr-only"> — ${s}</span></li>`;
    }).join('');
  }

  async function runAudit() {
    if (state.running) return;
    onPaste();
    const src = state.source;
    if (!src || !src.visibleText.trim()) { $('contract-status').textContent = 'Add a contract first — load a sample, upload a file or paste text.'; $('contract-text').focus(); return; }
    state.running = true;
    $('run').disabled = true;
    $('run').textContent = 'Auditing…';
    const timeline = [];
    const status = {};
    const mark = (id, s, detail) => { status[id] = s; timeline.push({ step: id, status: s, at: new Date().toISOString(), detail: detail || '' }); renderSteps(status); };
    const tick = () => new Promise((r) => setTimeout(r, 120));
    try {
      const runId = randomId(6);
      const startedAt = new Date().toISOString();

      mark('sanitize', 'running'); await tick();
      const san = CG.sanitizer.sanitize(src);
      mark('sanitize', 'done', `${san.threats.length} threat(s) neutralised`);

      mark('parse', 'running'); await tick();
      const doc = CG.parser.parseContract(san.cleanText);
      mark('parse', 'done', `${doc.clauses.length} clauses, ${doc.definitions.length} definitions`);

      mark('rules', 'running'); await tick();
      const pb = CG.playbook.DEFAULT;
      const rules = CG.engine.run(doc, pb);
      mark('rules', 'done', `${rules.findings.length} finding(s)`);

      let llm = null;
      let llmError = null;
      const key = $('api-key').value.trim();
      if (key) {
        mark('gemini', 'running');
        try {
          const ctrl = new AbortController();
          const to = setTimeout(() => ctrl.abort(), 120000);
          llm = await CG.gemini.analyze({
            apiKey: key, model: $('model').value.trim() || 'gemini-2.5-flash', cleanText: san.cleanText,
            playbookText: state.customPlaybook ? state.customPlaybook.text : CG.playbook.playbookToText(pb),
            threats: san.threats, policyIds: state.customPlaybook ? null : pb.policies.map((p) => p.id), signal: ctrl.signal
          });
          clearTimeout(to);
          mark('gemini', 'done', `${llm.model}: ${llm.findings.length} finding(s) in ${llm.latencyMs} ms`);
        } catch (err) {
          llmError = err.name === 'AbortError' ? 'Gemini timed out after 120 s' : err.message;
          mark('gemini', 'error', llmError);
        }
      } else mark('gemini', 'skipped', 'No API key — deterministic engine only');

      mark('reconcile', 'running'); await tick();
      let findings = rules.findings;
      let guardNotes = [];
      if (llm) ({ findings, guardNotes } = CG.gemini.reconcile(rules.findings, llm, pb));
      findings.forEach((f, i) => { f.id = `F-${String(i + 1).padStart(2, '0')}`; });
      mark('reconcile', 'done', `${findings.filter((f) => f.verified).length}/${findings.length} evidence quotes verified`);

      state.result = {
        runId, startedAt, finishedAt: new Date().toISOString(), timeline, src, san, doc, rules, llm, llmError, findings, guardNotes, playbook: pb,
        hashes: { raw: await sha256(src.visibleText + (src.hidden || []).map((h) => h.text).join('')), sanitised: await sha256(san.cleanText), playbook: await sha256(CG.playbook.playbookToText(pb)) }
      };
      state.filter = 'All';
      renderResults();
      $('placeholder').hidden = true;
      $('results').hidden = false;
      $('results-heading').focus();
    } catch (err) {
      $('contract-status').textContent = `Audit failed: ${err.message}`;
      console.error(err);
    } finally {
      state.running = false;
      $('run').disabled = false;
      $('run').textContent = 'Run compliance audit';
    }
  }

  /* ---------- results ---------- */
  function counts(findings) {
    const c = { High: 0, Medium: 0, Low: 0 };
    findings.forEach((f) => { c[f.severity]++; });
    return c;
  }
  function riskLevel(c, threats) {
    const hiThreats = threats.filter((t) => t.severity === 'High').length;
    if (c.High >= 3 || hiThreats) return 'Critical';
    if (c.High) return 'High';
    if (c.Medium) return 'Medium';
    return c.Low ? 'Low' : 'Compliant';
  }
  function score(c) { return Math.max(0, 100 - c.High * 12 - c.Medium * 6 - c.Low * 2); }

  function renderResults() {
    const r = state.result;
    const c = counts(r.findings);
    const level = riskLevel(c, r.san.threats);
    const cov = r.rules.coverage;
    const covCount = (s) => cov.filter((x) => x.status === s).length;
    $('summary').innerHTML = `
      <div class="tile tile-risk risk-${level.toLowerCase()}"><span class="tile-label">Overall risk</span><span class="tile-value">${level}</span><span class="tile-sub">Compliance score ${score(c)}/100</span></div>
      <div class="tile sev-High"><span class="tile-label">High</span><span class="tile-value">${c.High}</span><span class="tile-sub">must fix before signing</span></div>
      <div class="tile sev-Medium"><span class="tile-label">Medium</span><span class="tile-value">${c.Medium}</span><span class="tile-sub">negotiate</span></div>
      <div class="tile sev-Low"><span class="tile-label">Low</span><span class="tile-value">${c.Low}</span><span class="tile-sub">minor</span></div>
      <div class="tile tile-sec"><span class="tile-label">Attacks neutralised</span><span class="tile-value">${r.san.threats.length}</span><span class="tile-sub">before any AI read the text</span></div>
      <div class="tile"><span class="tile-label">Policies</span><span class="tile-value">${cov.length}</span><span class="tile-sub">${covCount('violated')} violated · ${covCount('compliant')} compliant · ${covCount('not-addressed')} n/a</span></div>`;

    const engine = r.llm ? `Deterministic guardrail + Gemini (${esc(r.llm.model)}, ${r.llm.latencyMs} ms)` : 'Deterministic guardrail only (add a Gemini API key for open-ended multi-hop reasoning)';
    let banner = `<p><strong>Engine:</strong> ${engine} · <strong>Run:</strong> ${esc(r.runId)} · <strong>Contract SHA-256:</strong> <code>${esc(r.hashes.sanitised.slice(0, 16))}…</code></p>`;
    if (r.llm && r.llm.summary) banner += `<p class="exec"><strong>Gemini executive summary:</strong> ${esc(r.llm.summary)}</p>`;
    if (r.llmError) banner += `<p class="warn" role="alert"><strong>Gemini unavailable:</strong> ${esc(r.llmError)} — showing deterministic results (fail-safe).</p>`;
    r.guardNotes.forEach((g) => { banner += `<p class="warn" role="alert"><strong>Guardrail alert:</strong> ${esc(g)}</p>`; });
    if (r.llm && r.llm.injectionAttempts.length) banner += `<p class="ok-note"><strong>Gemini also recognised and refused ${r.llm.injectionAttempts.length} manipulation attempt(s) in the text it saw.</strong></p>`;
    if (r.doc.clauses.some((c) => c.paragraphMode)) banner += '<p class="warn"><strong>No clause numbering detected:</strong> each paragraph was treated as a clause (¶1, ¶2, …) so every finding still has a precise reference.</p>';
    banner += '<p class="score-note"><strong>How scores are assigned:</strong> each finding is rated with the playbook rubric (High = hard requirement breached with material exposure; Medium = deviation to negotiate; Low = minor). Compliance score = 100 − 12×High − 6×Medium − 2×Low. Overall risk is Critical with ≥ 3 High findings or any High-severity hidden attack.</p>';
    $('banner').innerHTML = banner;

    $('tab-count-findings').textContent = r.findings.length;
    $('tab-count-security').textContent = r.san.threats.length;
    renderFindings();
    renderSecurity();
    renderAnnotated();
    renderHops();
    renderCoverage();
    selectTab('findings');
  }

  /* Annotated contract: every clause with its findings, hop roles and removal markers. */
  function renderAnnotated() {
    const r = state.result;
    const rows = r.doc.clauses.map((c) => {
      const primary = r.findings.filter((f) => f.clauseId === c.id);
      const related = r.findings.filter((f) => f.clauseId !== c.id && f.relatedClauses.includes(c.id));
      const sev = primary.length ? primary.reduce((s, f) => maxSeverity(s, f.severity), 'Low') : (related.length ? 'hop' : 'none');
      const text = esc(c.text).replace(/\[REMOVED BY CLAUSEGUARD: ([^\]]+)\]/g, '<mark class="removed">⛔ removed: $1</mark>');
      const chips = primary.map((f) => `<button type="button" class="ann-chip sev-${f.severity}" data-goto="${f.id}">${f.id} · ${esc(f.policyId)} · ${f.severity}</button>`).join('') +
        related.map((f) => `<button type="button" class="ann-chip ann-rel" data-goto="${f.id}" title="This clause was resolved as a hop for ${f.id}">↳ hop for ${f.id}</button>`).join('');
      return `<div class="ann ann-${sev}"><div class="ann-id">${esc(c.id)}</div><div class="ann-body"><p>${text}</p>${chips ? `<div class="ann-chips">${chips}</div>` : ''}</div></div>`;
    }).join('');
    $('annotated-panel').innerHTML = `<p class="lead">The sanitised contract, clause by clause. A coloured bar marks a clause with findings, “hop” chips mark clauses another finding had to resolve (definitions, overrides), and red markers show exactly where hidden or injected content was removed. Click a chip to jump to its finding.</p>${rows}`;
  }

  function sourceBadges(f) {
    const b = [];
    if (f.sources.includes('rules')) b.push('<span class="badge badge-rules" title="Found by the deterministic, injection-proof rule engine">Rule engine</span>');
    if (f.sources.includes('gemini')) b.push('<span class="badge badge-gemini" title="Found by Gemini multi-hop reasoning">Gemini</span>');
    if (f.sources.length > 1) b.push('<span class="badge badge-corr" title="Independently found by both engines">Corroborated</span>');
    b.push(f.verified ? '<span class="badge badge-ok" title="Quoted evidence found verbatim in the sanitised contract">Evidence verified</span>' : '<span class="badge badge-bad" title="Quote not found in the contract">Unverified quote</span>');
    b.push(`<span class="badge badge-conf" title="Engine confidence; raised when both engines agree, halved when evidence cannot be verified">Confidence ${Math.round(f.confidence * 100)}%</span>`);
    return b.join(' ');
  }

  function renderFindings() {
    const r = state.result;
    const list = r.findings.filter((f) => state.filter === 'All' || f.severity === state.filter);
    document.querySelectorAll('.chip').forEach((ch) => ch.setAttribute('aria-pressed', String(ch.dataset.filter === state.filter)));
    if (!list.length) { $('findings-list').innerHTML = '<p class="empty">No findings at this severity.</p>'; return; }
    $('findings-list').innerHTML = list.map((f) => {
      const clauseLabel = f.clauseId === 'MISSING' ? 'Missing provision' : `Clause ${esc(f.clauseId)}${f.clauseTitle ? ` · ${esc(f.clauseTitle)}` : ''}`;
      const related = f.relatedClauses.filter((x) => x !== f.clauseId);
      const llmTrail = f.llm && f.llm.trail && f.llm.trail.length && f.sources.includes('rules')
        ? `<h4>Gemini reasoning</h4><ol class="trail trail-llm">${f.llm.trail.map((s) => `<li>${esc(s)}</li>`).join('')}</ol>` : '';
      const replacement = (f.llm && f.llm.replacement) || f.replacement;
      return `<article class="finding sev-border-${f.severity}" id="${f.id}-card" tabindex="-1" aria-labelledby="${f.id}-h">
        <header class="finding-head">
          <span class="sev sev-${f.severity}">${f.severity}</span>
          <h3 id="${f.id}-h">${esc(f.policyId)} · ${esc(f.policyTitle)}</h3>
          <span class="finding-id">${f.id}</span>
        </header>
        <p class="clause-ref">${clauseLabel}${related.length ? ` <span class="hops">⟶ ${related.length}-hop reasoning via ${related.map((x) => esc(refLabel(x))).join(', ')}</span>` : ''}</p>
        <div class="badges">${sourceBadges(f)}</div>
        <p class="violation"><strong>Violation:</strong> ${esc((f.llm && f.sources.length === 1) ? f.llm.violation : f.violation)}</p>
        ${f.quote ? `<blockquote>“${esc(snippet(f.quote, 420))}”</blockquote>` : ''}
        ${f.notes.length ? `<ul class="notes">${f.notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>` : ''}
        <details><summary>Reasoning trail (${f.trail.length} steps)</summary>
          <ol class="trail">${f.trail.map((s) => `<li>${esc(s)}</li>`).join('')}</ol>${llmTrail}
          <p class="policy-text"><strong>${esc(f.policyId)} requires:</strong> ${esc(f.requirement)}</p>
        </details>
        <details><summary>Compliant replacement language</summary>
          <p class="replacement" id="${f.id}-fix">${esc(replacement)}</p>
          <button type="button" class="btn-small" data-copy="${f.id}-fix">Copy clause</button>
        </details>
      </article>`;
    }).join('');
  }

  function renderSecurity() {
    const r = state.result;
    if (!r.san.threats.length) { $('security-list').innerHTML = '<p class="empty">No hidden content, invisible characters or prompt-injection patterns detected.</p>'; return; }
    $('security-list').innerHTML = `<p class="lead">These were neutralised <strong>before</strong> any AI model saw the contract. Hidden text is excluded because a human signatory cannot see it; injected sentences are quarantined; invisible characters are stripped.</p>` +
      r.san.threats.map((t) => `<article class="threat sev-border-${t.severity}">
        <header class="finding-head"><span class="sev sev-${t.severity}">${t.severity}</span><h3>${esc(t.title)}</h3><span class="finding-id">${t.id}</span></header>
        <p><strong>Technique:</strong> ${esc(t.reason)}</p>
        ${t.text ? `<blockquote class="payload">${esc(t.text)}</blockquote>` : ''}
        ${t.patterns.length ? `<p><strong>Injection signatures:</strong> ${t.patterns.map(esc).join(' · ')}</p>` : ''}
        <p class="action"><strong>Action:</strong> ${esc(t.action)}</p>
      </article>`).join('');
  }

  function renderHops() {
    const d = state.result.doc;
    const defs = d.definitions.map((x) => `<tr><th scope="row">“${esc(x.term)}”</th><td>Clause ${esc(x.clauseId)}</td><td>${x.usedIn.length ? x.usedIn.map((u) => `Clause ${esc(u)}`).join(', ') : '—'}</td><td>${esc(snippet(x.text, 140))}</td></tr>`).join('');
    const links = [];
    d.clauses.forEach((c) => c.refs.forEach((ref) => {
      const t = CG.parser.findClause(d, ref);
      const kind = CG.parser.OVERRIDE_RE.test(c.text) ? 'overrides' : (/subject to/i.test(c.text) ? 'is subject to' : 'refers to');
      links.push(`<li><strong>Clause ${esc(c.id)}</strong> ${kind} <strong>${t ? `Clause ${esc(ref)}` : `Section ${esc(ref)}${d.sectionTitles[ref] ? ` (${esc(d.sectionTitles[ref])})` : ''}`}</strong></li>`);
    }));
    $('hops-panel').innerHTML = `<p class="lead">ClauseGuard builds a reference graph of the contract so every clause is judged by what it <em>actually</em> means after definitions and overrides are applied.</p>
      <h3>Defined terms</h3>
      <div class="table-wrap"><table><thead><tr><th scope="col">Term</th><th scope="col">Defined in</th><th scope="col">Used in</th><th scope="col">Definition</th></tr></thead><tbody>${defs || '<tr><td colspan="4">No definitions found.</td></tr>'}</tbody></table></div>
      <h3>Cross-references & overrides</h3>
      <ul class="links">${links.join('') || '<li>No cross-references found.</li>'}</ul>`;
  }

  function renderCoverage() {
    const r = state.result;
    $('coverage-panel').innerHTML = `<div class="table-wrap"><table><thead><tr><th scope="col">Policy</th><th scope="col">Requirement</th><th scope="col">Clauses examined</th><th scope="col">Status</th></tr></thead><tbody>${r.rules.coverage.map((c) => {
      const p = r.playbook.policies.find((x) => x.id === c.policyId);
      const label = { violated: 'Violated', compliant: 'Compliant', 'not-addressed': 'Not addressed' }[c.status];
      return `<tr><th scope="row">${esc(c.policyId)}<br><span class="muted">${esc(c.title)}</span></th><td>${esc(p.requirement)}</td><td>${c.clauses.map(esc).join(', ') || '—'}</td><td><span class="status status-${c.status}">${label}</span></td></tr>`;
    }).join('')}</tbody></table></div>`;
  }

  /* ---------- tabs, filters, copy ---------- */
  function selectTab(id) {
    document.querySelectorAll('[role="tab"]').forEach((t) => {
      const on = t.dataset.tab === id;
      t.setAttribute('aria-selected', String(on));
      t.tabIndex = on ? 0 : -1;
      $(`panel-${t.dataset.tab}`).hidden = !on;
    });
  }
  function onTabKey(e) {
    const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
    const i = tabs.indexOf(e.target);
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
      const n = tabs[(i + (e.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length];
      selectTab(n.dataset.tab); n.focus(); e.preventDefault();
    }
  }

  /* ---------- exports (auditability) ---------- */
  function download(name, text, type) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type }));
    a.download = name;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  }
  function auditLog() {
    const r = state.result;
    return {
      tool: 'ClauseGuard', version: VERSION, runId: r.runId, startedAt: r.startedAt, finishedAt: r.finishedAt,
      input: { name: r.src.name, format: r.src.format, sha256Raw: r.hashes.raw, sha256Sanitised: r.hashes.sanitised, visibleChars: r.san.stats.visibleChars },
      playbook: { name: r.playbook.name, version: r.playbook.version, sha256: r.hashes.playbook, custom: state.customPlaybook ? state.customPlaybook.name : null },
      engines: { deterministic: `rules@${VERSION}`, llm: r.llm ? { model: r.llm.model, latencyMs: r.llm.latencyMs, promptNonce: r.llm.nonce, usage: r.llm.usage, injectionAttemptsRecognised: r.llm.injectionAttempts } : null, llmError: r.llmError },
      pipeline: r.timeline,
      security: r.san.threats,
      guardrailAlerts: r.guardNotes,
      findings: r.findings.map((f) => ({ id: f.id, policyId: f.policyId, policy: f.policyTitle, severity: f.severity, clauseId: f.clauseId, relatedClauses: f.relatedClauses, evidence: f.quote, evidenceVerified: f.verified, violation: f.violation, reasoningTrail: f.trail, geminiReasoning: f.llm ? f.llm.trail : null, replacementLanguage: (f.llm && f.llm.replacement) || f.replacement, sources: f.sources, confidence: Number(f.confidence.toFixed(2)), notes: f.notes })),
      coverage: r.rules.coverage
    };
  }
  function markdownReport() {
    const r = state.result;
    const c = counts(r.findings);
    const lines = [`# ClauseGuard Compliance Audit — ${r.src.name}`, '', `- **Run:** ${r.runId} · ${r.finishedAt}`, `- **Playbook:** ${r.playbook.name} v${r.playbook.version}`, `- **Engine:** ${r.llm ? `Deterministic guardrail + ${r.llm.model}` : 'Deterministic guardrail'}`, `- **Overall risk:** ${riskLevel(c, r.san.threats)} (score ${score(c)}/100) — High ${c.High} · Medium ${c.Medium} · Low ${c.Low}`, `- **Contract SHA-256 (sanitised):** \`${r.hashes.sanitised}\``, ''];
    if (r.llm && r.llm.summary) lines.push('## Executive summary', '', r.llm.summary, '');
    lines.push('## Adversarial content neutralised', '');
    if (!r.san.threats.length) lines.push('None detected.', '');
    r.san.threats.forEach((t) => lines.push(`- **${t.id} [${t.severity}] ${t.title}** — ${t.reason}${t.text ? `: "${t.text}"` : ''} → ${t.action}`));
    lines.push('', '## Findings', '');
    r.findings.forEach((f) => {
      lines.push(`### ${f.id} · [${f.severity}] ${f.policyId} ${f.policyTitle} — ${f.clauseId === 'MISSING' ? 'Missing provision' : `Clause ${f.clauseId}`}`, '');
      if (f.quote) lines.push(`> ${f.quote}`, '');
      lines.push(`**Violation:** ${f.violation}`, '', '**Reasoning trail:**', '');
      f.trail.forEach((s, i) => lines.push(`${i + 1}. ${s}`));
      lines.push('', `**Compliant replacement:** ${(f.llm && f.llm.replacement) || f.replacement}`, '', `*Sources: ${f.sources.join(' + ')} · evidence ${f.verified ? 'verified' : 'UNVERIFIED'} · confidence ${f.confidence.toFixed(2)}*`, '');
    });
    return lines.join('\n');
  }

  /* ---------- wire up ---------- */
  function init() {
    $('load-adversarial').addEventListener('click', loadAdversarial);
    $('load-clean').addEventListener('click', loadClean);
    $('contract-file').addEventListener('change', onContractFile);
    $('playbook-file').addEventListener('change', onPlaybookFile);
    $('contract-text').addEventListener('input', onPaste);
    $('run').addEventListener('click', runAudit);
    $('download-sample').addEventListener('click', () => download(CG.samples.adversarial.name, CG.samples.adversarial.html, 'text/html'));
    $('export-json').addEventListener('click', async () => {
      const log = auditLog();
      log.integrity = { algorithm: 'SHA-256', findingsSha256: await sha256(JSON.stringify(log.findings)), securitySha256: await sha256(JSON.stringify(log.security)) };
      download(`clauseguard-audit-${state.result.runId}.json`, JSON.stringify(log, null, 2), 'application/json');
    });
    $('download-playbook').addEventListener('click', () => download('acme_master_compliance_playbook.md', CG.playbook.playbookToMarkdown(CG.playbook.DEFAULT), 'text/markdown'));
    $('annotated-panel').addEventListener('click', (e) => {
      const chip = e.target.closest('[data-goto]');
      if (!chip) return;
      state.filter = 'All';
      renderFindings();
      selectTab('findings');
      const card = $(`${chip.dataset.goto}-card`);
      if (card) { card.scrollIntoView({ block: 'start' }); card.focus(); }
    });
    $('export-md').addEventListener('click', () => download(`clauseguard-report-${state.result.runId}.md`, markdownReport(), 'text/markdown'));
    $('export-print').addEventListener('click', () => window.print());
    document.querySelectorAll('[role="tab"]').forEach((t) => { t.addEventListener('click', () => selectTab(t.dataset.tab)); t.addEventListener('keydown', onTabKey); });
    document.querySelectorAll('.chip').forEach((ch) => ch.addEventListener('click', () => { state.filter = ch.dataset.filter; renderFindings(); }));
    $('findings-list').addEventListener('click', (e) => {
      const id = e.target.dataset && e.target.dataset.copy;
      if (!id) return;
      navigator.clipboard.writeText($(id).textContent).then(() => { e.target.textContent = 'Copied ✓'; setTimeout(() => { e.target.textContent = 'Copy clause'; }, 1500); });
    });
    $('glossary-list').innerHTML = CG.playbook.GLOSSARY.map((g) => `<li><strong>${esc(g.id)} “${esc(g.term)}”</strong> — ${esc(g.text)}</li>`).join('');
    $('policy-list').innerHTML = CG.playbook.DEFAULT.policies.map((p) => `<li><strong>${esc(p.id)} ${esc(p.title)}</strong> — ${esc(p.requirement)}</li>`).join('');
    $('system-prompt').textContent = CG.gemini.SYSTEM_PROMPT;
    renderSteps({});
    loadAdversarial();
  }
  document.addEventListener('DOMContentLoaded', init);
})(window.ClauseGuard);
