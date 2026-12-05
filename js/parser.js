/* ClauseGuard — contract structure parser.
 * Builds the knowledge graph used for multi-hop reasoning:
 *   clauses  →  defined terms  →  cross-references ("Section 12.3", "subject to")  →  overrides ("Notwithstanding …").
 */
window.ClauseGuard = window.ClauseGuard || {};
(function (CG) {
  'use strict';
  const { escapeRegExp } = CG.util;

  const HEAD_RE = /^\s*(?:(?:section|clause|article)\s+)?(\d{1,2}(?:\.\d{1,2}){0,3})[.)]?\s+(\S.*)$/i;
  const DEF_RE = /["“]([^"”]{2,60})["”]\s+(?:means|shall mean|refers to|is defined as|shall have the meaning)\b/g;
  const XREF_RE = /\b(?:Sections?|Clauses?|Articles?)\s+(\d{1,2}(?:\.\d{1,2}){0,3})/gi;
  const OVERRIDE_RE = /\b(notwithstanding|in lieu of|supersed\w*|prevail\w*|overrid\w*|shall control)\b/i;

  const titleCase = (s) => s.toLowerCase().replace(/\b([a-z])/g, (c) => c.toUpperCase()).replace(/\b(And|Of|The|To|In|For)\b/g, (w) => w.toLowerCase());

  function isHeading(id, body) {
    return !id.includes('.') && body.length <= 60 && !/[.;:,]$/.test(body) && body.split(/\s+/).length <= 7;
  }

  function parseContract(text) {
    const lines = String(text || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    const clauses = [];
    const sectionTitles = {};
    let cur = { id: 'Preamble', section: 'Preamble', title: 'Preamble', lines: [] };
    const push = () => { if (cur.lines.length) { cur.text = cur.lines.join(' ').replace(/\s+/g, ' ').trim(); clauses.push(cur); } };

    for (const line of lines) {
      const m = HEAD_RE.exec(line);
      if (m) {
        const id = m[1].replace(/\.$/, '');
        const body = m[2].trim();
        const section = id.split('.')[0];
        push();
        if (isHeading(id, body)) {
          sectionTitles[section] = titleCase(body);
          cur = { id, section, title: sectionTitles[section], lines: [] };
          continue;
        }
        let title = sectionTitles[section] || '';
        const tm = /^([A-Z][A-Za-z'&-]*(?:\s+(?:[A-Z][A-Za-z'&-]*|and|of|the|to|for|in)){0,5})\.\s+(.+)$/.exec(body);
        if (tm && !/^(The|This|Each|Either|Vendor|Customer|No|In|If|All|Any)$/.test(tm[1])) title = tm[1];
        cur = { id, section, title, lines: [body] };
      } else {
        cur.lines.push(line);
      }
    }
    push();

    // Fallback for unnumbered contracts: every paragraph becomes an addressable clause (¶1, ¶2, …)
    if (clauses.filter((c) => c.id !== 'Preamble').length < 3) {
      clauses.length = 0;
      let title = '';
      let n = 0;
      for (const line of lines) {
        if (/^\[REMOVED BY CLAUSEGUARD/.test(line) && clauses.length) { clauses[clauses.length - 1].text += ' ' + line; continue; }
        if (line.length <= 60 && !/[.;:,]$/.test(line) && line.split(/\s+/).length <= 7) { title = titleCase(line); continue; }
        n++;
        clauses.push({ id: `¶${n}`, section: `¶${n}`, title, text: line, paragraphMode: true });
      }
    }

    const order = {};
    clauses.forEach((c, i) => {
      order[c.id] = i;
      c.index = i;
      c.isDefinition = /^["“][^"”]{2,60}["”]\s+(means|shall mean|refers to|is defined as)/.test(c.text);
      c.refs = [];
      XREF_RE.lastIndex = 0;
      let x;
      while ((x = XREF_RE.exec(c.text)) !== null) if (!c.refs.includes(x[1])) c.refs.push(x[1]);
    });

    const definitions = [];
    for (const c of clauses) {
      DEF_RE.lastIndex = 0;
      let d;
      while ((d = DEF_RE.exec(c.text)) !== null) {
        const term = d[1].trim();
        if (!definitions.some((e) => e.term === term)) definitions.push({ term, clauseId: c.id, text: c.text });
      }
    }
    // usage index: which clauses use which defined term
    for (const d of definitions) {
      const re = termRegex(d.term);
      d.usedIn = clauses.filter((c) => c.id !== d.clauseId && re.test(c.text)).map((c) => c.id);
    }
    return { clauses, definitions, sectionTitles, order, text };
  }

  const termCache = new Map();
  function termRegex(term) {
    if (!termCache.has(term)) termCache.set(term, new RegExp(`(?<![A-Za-z])${escapeRegExp(term)}(?![A-Za-z])`));
    return termCache.get(term);
  }

  function findClause(doc, id) { return doc.clauses.find((c) => c.id === id) || null; }

  /** Resolve every hop needed to understand a clause: definitions (2 levels deep), cross-references and overrides. */
  function buildContext(clause, doc) {
    const hops = [];
    const seen = new Set([clause.id]);

    const addDefs = (text, depth, via) => {
      for (const d of doc.definitions) {
        const key = 'def:' + d.term;
        if (seen.has(key) || d.clauseId === clause.id) continue;
        if (termRegex(d.term).test(text)) {
          seen.add(key);
          hops.push({ type: 'definition', term: d.term, clauseId: d.clauseId, text: d.text, depth, via });
          if (depth < 2) addDefs(d.text, depth + 1, d.term);
        }
      }
    };
    addDefs(clause.text, 1, null);

    for (const ref of clause.refs) {
      const target = findClause(doc, ref);
      if (target) {
        if (seen.has(target.id)) continue;
        seen.add(target.id);
        const subj = new RegExp(`subject to\\s+(?:section|clause)\\s+${escapeRegExp(ref)}`, 'i').test(clause.text);
        const overrides = OVERRIDE_RE.test(target.text) && target.refs.includes(clause.id);
        hops.push({ type: overrides ? 'override' : (subj ? 'subject-to' : 'crossref'), clauseId: target.id, text: target.text, ref });
      } else if (doc.sectionTitles[ref]) {
        hops.push({ type: 'section-ref', clauseId: ref, text: `Section ${ref}: ${doc.sectionTitles[ref]}`, ref });
      }
    }
    for (const other of doc.clauses) {
      if (seen.has(other.id) || other.id === clause.id) continue;
      if (other.refs.includes(clause.id) && OVERRIDE_RE.test(other.text)) {
        seen.add(other.id);
        hops.push({ type: 'override', clauseId: other.id, text: other.text, ref: clause.id });
      }
    }
    return { clause, hops, expanded: [clause.text].concat(hops.map((h) => h.text)).join('\n'), doc };
  }

  CG.parser = { parseContract, buildContext, termRegex, findClause, OVERRIDE_RE };
})(window.ClauseGuard);
