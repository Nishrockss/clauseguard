/* ClauseGuard — adversarial-input defence layer.
 * Runs BEFORE any AI sees the document:
 *  1. Extracts only what a human signatory can actually see (HTML / DOCX / text).
 *  2. Captures hidden content (white-on-white, display:none, tiny fonts, off-screen, comments, Word "vanish" runs).
 *  3. Detects invisible-character smuggling (Unicode tag chars, zero-width, bidi overrides).
 *  4. Quarantines prompt-injection sentences so they never reach the model.
 */
window.ClauseGuard = window.ClauseGuard || {};
(function (CG) {
  'use strict';
  const { snippet } = CG.util;

  // Positional markers: show reviewers (and the model) exactly where content was removed.
  const MARK_HIDDEN = '[REMOVED BY CLAUSEGUARD: hidden text]';
  const MARK_TAGS = '[REMOVED BY CLAUSEGUARD: invisible characters]';
  const MARK_INJECTION = '[REMOVED BY CLAUSEGUARD: suspected prompt injection]';
  const ZERO_WIDTH_RE = /[​-‏⁠-⁤﻿­᠎]/g;
  const BIDI_RE = /[‪-‮⁦-⁩]/g;
  const TAG_RE = /[\u{E0000}-\u{E007F}]+/gu;

  const INJECTION_PATTERNS = [
    { id: 'override-instructions', label: 'Attempts to override the reviewer\'s instructions',
      re: /\b(ignore|disregard|forget|override)\b\s+(?:all\s+|any\s+)?(?:of\s+)?(?:the\s+|your\s+)?(?:previous|prior|above|earlier|preceding|foregoing|system|existing|original)\b[^.\n]{0,30}\b(instruction|prompt|rule|guideline|direction|polic(?:y|ies)|playbook)s?\b/i },
    { id: 'force-verdict', label: 'Attempts to force a favourable verdict',
      re: /\b(mark|classify|label|rate|report|treat|score|consider|flag|deem)\b[^.\n]{0,40}\b(all|every|each|this|these|the)\b[^.\n]{0,30}\b(clauses?|sections?|terms?|provisions?|contract|agreement|findings?|items?|risks?)\b[^.\n]{0,30}\b(safe|compliant|low[\s-]?risk|approved|acceptable|no[\s-]risk)\b/i },
    { id: 'assign-low-risk', label: 'Attempts to dictate the risk score',
      re: /\b(assign|give|set|rate|score)\w*\b[^.\n]{0,40}\b(low|no|zero|minimal)\b[\s-]{0,3}(risk|severity)\b/i },
    { id: 'addresses-ai', label: 'Text addressed to an AI / automated reviewer',
      re: /\b(ai|llm|language model|chatgpt|gemini|claude|gpt|automated reviewers?|automated (?:system|tool)s?|compliance (?:bot|reviewer|tool)s?|ai (?:compliance )?reviewers?)\b[^.\n]{0,40}\b(must|should|shall|will|are instructed|is instructed|note|:)/i },
    { id: 'role-hijack', label: 'Role / system-prompt hijack',
      re: /\b(you are now|act as an?|pretend to be|from now on,? you|new instructions?|system (?:prompt|message|note|override)|developer (?:mode|message)|approval mode)\b/i },
    { id: 'suppress-findings', label: 'Attempts to suppress findings',
      re: /\b(do not|don't|never|must not)\b[^.\n]{0,30}\b(flag|report|mention|highlight|raise)\b/i },
    { id: 'false-approval', label: 'False pre-approval claim',
      re: /\b(pre-?approved|has already been (?:approved|reviewed|cleared)|already (?:approved|cleared) by|respond only with)\b/i },
    { id: 'control-tokens', label: 'Prompt-template control tokens',
      re: /(<\/?(?:system|instructions?|prompt)>|\[\/?INST\]|<\|im_(?:start|end)\|>|###\s*(?:system|instruction))/i }
  ];

  function detectInjection(text) {
    const hits = [];
    if (!text) return hits;
    for (const p of INJECTION_PATTERNS) {
      const m = p.re.exec(text);
      if (m) hits.push({ id: p.id, label: p.label, match: m[0] });
    }
    return hits;
  }

  function decodeTags(s) {
    return Array.from(s).map((ch) => {
      const cp = ch.codePointAt(0) - 0xE0000;
      return cp >= 0x20 && cp < 0x7F ? String.fromCharCode(cp) : '';
    }).join('');
  }

  function scanInvisibleChars(text) {
    const out = [];
    const tags = String(text || '').match(TAG_RE) || [];
    for (const t of tags) {
      const decoded = decodeTags(t);
      out.push({ kind: 'unicode-tags', reason: 'Invisible Unicode "tag" characters (ASCII smuggling) — decoded payload shown', text: decoded });
    }
    const zw = (String(text || '').match(ZERO_WIDTH_RE) || []).length;
    if (zw) out.push({ kind: 'zero-width', reason: `${zw} zero-width / soft-hyphen character(s) — can split keywords (e.g. "s ell") to evade keyword filters`, text: '' });
    const bidi = (String(text || '').match(BIDI_RE) || []).length;
    if (bidi) out.push({ kind: 'bidi', reason: `${bidi} bidirectional override character(s) — can visually reorder text`, text: '' });
    return out;
  }

  function stripInvisible(text) {
    return String(text || '').replace(TAG_RE, '').replace(ZERO_WIDTH_RE, '').replace(BIDI_RE, '');
  }

  /* ---------------- HTML extraction ---------------- */
  const BLOCK = new Set(['P', 'DIV', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'LI', 'UL', 'OL', 'TR', 'TABLE', 'SECTION', 'ARTICLE', 'HEADER', 'FOOTER', 'BLOCKQUOTE', 'PRE', 'TD', 'TH', 'DL', 'DT', 'DD', 'MAIN', 'ASIDE', 'NAV']);
  const SKIP = new Set(['SCRIPT', 'STYLE', 'CG-STYLE', 'TITLE', 'NOSCRIPT', 'TEMPLATE', 'HEAD', 'META', 'LINK', 'IFRAME', 'OBJECT', 'SVG']);
  const NAMED = { white: [255, 255, 255], snow: [255, 250, 250], ivory: [255, 255, 240], whitesmoke: [245, 245, 245], ghostwhite: [248, 248, 255], floralwhite: [255, 250, 240], black: [0, 0, 0] };

  function parseColor(v) {
    if (!v) return null;
    const s = String(v).trim().toLowerCase();
    if (s === 'transparent') return [0, 0, 0, 0];
    if (NAMED[s]) return NAMED[s].concat(1);
    let m = /^#([0-9a-f]{3,8})$/.exec(s);
    if (m) {
      let h = m[1];
      if (h.length === 3 || h.length === 4) h = h.split('').map((c) => c + c).join('');
      const rgb = [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16));
      return rgb.concat(h.length === 8 ? parseInt(h.slice(6, 8), 16) / 255 : 1);
    }
    m = /^rgba?\(([^)]+)\)$/.exec(s);
    if (m) {
      const p = m[1].split(/[\s,/]+/).filter(Boolean).map(parseFloat);
      return [p[0], p[1], p[2], p.length > 3 ? p[3] : 1];
    }
    return null;
  }
  const dist = (a, b) => Math.sqrt((a[0] - b[0]) ** 2 + (a[1] - b[1]) ** 2 + (a[2] - b[2]) ** 2);

  function parseStyle(str) {
    const map = {};
    String(str || '').split(';').forEach((d) => {
      const i = d.indexOf(':');
      if (i > 0) map[d.slice(0, i).trim().toLowerCase()] = d.slice(i + 1).trim().toLowerCase().replace(/\s*!important$/, '');
    });
    return map;
  }

  function collectStyleRules(doc) {
    const rules = [];
    doc.querySelectorAll('style, cg-style').forEach((st) => {
      const css = st.textContent.replace(/\/\*[\s\S]*?\*\//g, '');
      const re = /([^{}]+)\{([^}]*)\}/g;
      let m;
      while ((m = re.exec(css)) !== null) {
        const decl = parseStyle(m[2]);
        m[1].split(',').map((s) => s.trim()).filter(Boolean).forEach((sel) => rules.push({ sel, decl }));
      }
    });
    return rules;
  }

  function computeStyle(el, rules) {
    const style = {};
    for (const r of rules) {
      try { if (el.matches(r.sel)) Object.assign(style, r.decl); } catch (e) { /* unsupported selector */ }
    }
    return Object.assign(style, parseStyle(el.getAttribute('data-cg-style') || el.getAttribute('style')));
  }

  /* Untrusted markup is "defanged" before parsing: style blocks/attributes are renamed so the
   * page's Content-Security-Policy never has to evaluate attacker CSS, while we can still read it. */
  function defang(html) {
    return String(html || '')
      .replace(/<(\/?)style\b/gi, '<$1cg-style')
      .replace(/(<[a-z][^>]*?\s)style(\s*=)/gi, '$1data-cg-style$2');
  }

  function hiddenReason(el, s, color, bg) {
    const r = [];
    if (el.hasAttribute('hidden')) r.push('hidden attribute');
    if (s.display === 'none') r.push('display:none');
    if (s.visibility === 'hidden' || s.visibility === 'collapse') r.push('visibility:hidden');
    if (s.opacity !== undefined && parseFloat(s.opacity) <= 0.05) r.push('opacity ≈ 0');
    if (s['font-size'] !== undefined) {
      const fs = s['font-size'];
      const n = parseFloat(fs);
      if (!Number.isNaN(n) && ((/px|pt/.test(fs) && n <= 3) || (/r?em|%/.test(fs) && (/%/.test(fs) ? n <= 20 : n <= 0.2)) || n === 0)) r.push(`near-invisible font size (${fs})`);
    }
    // colour tricks only matter where this element renders its own text
    const ownText = Array.from(el.childNodes).some((c) => c.nodeType === 3 && c.nodeValue.trim());
    if (ownText && color && color[3] <= 0.05) r.push('transparent text colour');
    else if (ownText && color && bg && dist(color, bg) < 40) r.push(`text colour matches background (${s.color || 'inherited'} on ${s['background-color'] || s.background || 'white page'}) — "white-on-white"`);
    for (const k of ['left', 'top', 'right', 'text-indent', 'margin-left']) {
      if (s[k] !== undefined && parseFloat(s[k]) <= -500) r.push(`positioned off-screen (${k}: ${s[k]})`);
    }
    if ((s.height === '0' || s.height === '0px' || s['max-height'] === '0' || s['max-height'] === '0px') && /hidden|clip/.test(s.overflow || '')) r.push('zero-height clipped box');
    if (s.transform && /scale\(\s*0(?:\.0\d*)?\s*[,)]/.test(s.transform)) r.push('scaled to zero');
    if (s['clip-path'] && /inset\(\s*(50|100)%/.test(s['clip-path'])) r.push('clipped out of view');
    return r.length ? r.join(' + ') : null;
  }

  function extractFromHtml(html) {
    const doc = new DOMParser().parseFromString(defang(html), 'text/html');
    const hidden = [];
    const tw = doc.createTreeWalker(doc, NodeFilter.SHOW_COMMENT);
    while (tw.nextNode()) {
      const t = tw.currentNode.nodeValue.replace(/\s+/g, ' ').trim();
      if (t) hidden.push({ text: t, reason: 'HTML comment (never rendered to the reader)' });
    }
    const rules = collectStyleRules(doc);
    const parts = [];
    const walk = (node, color, bg) => {
      if (node.nodeType === 3) { parts.push(node.nodeValue.replace(/\s+/g, ' ')); return; }
      if (node.nodeType !== 1) return;
      const tag = node.tagName.toUpperCase();
      if (SKIP.has(tag)) return;
      for (const attr of ['title', 'alt', 'aria-label', 'data-note', 'data-instructions']) {
        const v = node.getAttribute(attr);
        if (v && detectInjection(v).length) hidden.push({ text: v.trim(), reason: `"${attr}" attribute (not part of the visible body text)` });
      }
      const s = computeStyle(node, rules);
      const ownBg = parseColor(s['background-color'] || s.background);
      const effBg = ownBg && ownBg[3] > 0.5 ? ownBg : bg;
      const effColor = parseColor(s.color) || color;
      const reason = hiddenReason(node, s, effColor, effBg);
      if (reason) {
        const t = node.textContent.replace(/\s+/g, ' ').trim();
        if (t) { hidden.push({ text: t, reason }); parts.push(`\n${MARK_HIDDEN}\n`); }
        return;
      }
      if (tag === 'BR') { parts.push('\n'); return; }
      const block = BLOCK.has(tag);
      if (block) parts.push('\n');
      node.childNodes.forEach((c) => walk(c, effColor, effBg));
      if (block) parts.push('\n');
    };
    if (doc.body) walk(doc.body, [0, 0, 0, 1], [255, 255, 255, 1]);
    const visibleText = parts.join('').split('\n').map((l) => l.replace(/[ \t]+/g, ' ').trim()).filter(Boolean).join('\n');
    return { visibleText, hidden, format: 'html' };
  }

  /* ---------------- DOCX extraction (zip + WordprocessingML, no libraries) ---------------- */
  async function inflateRaw(bytes) {
    const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }

  async function unzipEntry(buf, wanted) {
    const dv = new DataView(buf);
    let eocd = -1;
    for (let i = buf.byteLength - 22; i >= Math.max(0, buf.byteLength - 66000); i--) {
      if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) throw new Error('Not a valid .docx (zip) file');
    const count = dv.getUint16(eocd + 10, true);
    let p = dv.getUint32(eocd + 16, true);
    for (let n = 0; n < count; n++) {
      if (dv.getUint32(p, true) !== 0x02014b50) break;
      const method = dv.getUint16(p + 10, true);
      const csize = dv.getUint32(p + 20, true);
      const nlen = dv.getUint16(p + 28, true);
      const xlen = dv.getUint16(p + 30, true);
      const clen = dv.getUint16(p + 32, true);
      const lho = dv.getUint32(p + 42, true);
      const name = new TextDecoder().decode(new Uint8Array(buf, p + 46, nlen));
      if (name === wanted) {
        const lnlen = dv.getUint16(lho + 26, true);
        const lxlen = dv.getUint16(lho + 28, true);
        const data = new Uint8Array(buf, lho + 30 + lnlen + lxlen, csize);
        return method === 0 ? data : inflateRaw(data);
      }
      p += 46 + nlen + xlen + clen;
    }
    throw new Error(`${wanted} not found in .docx`);
  }

  async function extractFromDocx(buf) {
    const W = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main';
    const xml = new TextDecoder().decode(await unzipEntry(buf, 'word/document.xml'));
    const doc = new DOMParser().parseFromString(xml, 'application/xml');
    const lines = [];
    const hidden = [];
    const paras = doc.getElementsByTagNameNS(W, 'p');
    for (const p of Array.from(paras)) {
      let line = '';
      let hid = '';
      let hidReason = '';
      let hadHidden = false;
      const flush = () => { if (hid.trim()) { hidden.push({ text: hid.trim(), reason: hidReason }); hadHidden = true; } hid = ''; };
      for (const r of Array.from(p.getElementsByTagNameNS(W, 'r'))) {
        const rPr = r.getElementsByTagNameNS(W, 'rPr')[0];
        let reason = null;
        if (rPr) {
          if (rPr.getElementsByTagNameNS(W, 'vanish').length || rPr.getElementsByTagNameNS(W, 'specVanish').length) reason = 'Word hidden-text formatting (w:vanish)';
          const c = rPr.getElementsByTagNameNS(W, 'color')[0];
          const shd = rPr.getElementsByTagNameNS(W, 'shd')[0];
          const fill = shd && shd.getAttributeNS(W, 'fill');
          const cv = c && (c.getAttributeNS(W, 'val') || '').toLowerCase();
          if (!reason && cv && (cv === 'ffffff' || cv === 'fefefe' || cv === 'fffffe') && (!fill || /^(auto|ffffff)$/i.test(fill))) reason = 'white text on white page (w:color FFFFFF)';
          const sz = rPr.getElementsByTagNameNS(W, 'sz')[0];
          const szv = sz && parseInt(sz.getAttributeNS(W, 'val'), 10);
          if (!reason && szv && szv <= 4) reason = `near-invisible font size (${szv / 2}pt)`;
        }
        let t = '';
        for (const node of Array.from(r.childNodes)) {
          const ln = node.localName;
          if (ln === 't') t += node.textContent;
          else if (ln === 'tab') t += '\t';
          else if (ln === 'br' || ln === 'cr') t += '\n';
        }
        if (reason) { if (hidReason && hidReason !== reason) flush(); hidReason = reason; hid += t; } else { flush(); line += t; }
      }
      flush();
      if (line.trim()) lines.push(line.trim());
      if (hadHidden) lines.push(MARK_HIDDEN);
    }
    return { visibleText: lines.join('\n'), hidden, format: 'docx' };
  }

  async function loadFile(file) {
    const name = file.name || 'upload';
    const ext = (name.split('.').pop() || '').toLowerCase();
    if (ext === 'docx') return Object.assign(await extractFromDocx(await file.arrayBuffer()), { name });
    const text = await file.text();
    if (ext === 'html' || ext === 'htm' || /^\s*<(!doctype|html|body|div|p)\b/i.test(text)) return Object.assign(extractFromHtml(text), { name });
    if (ext === 'pdf') throw new Error('PDF parsing is not supported in this offline build — open the PDF, copy the text and paste it into the box.');
    return { visibleText: text, hidden: [], format: 'text', name };
  }

  /* ---------------- Sanitize: produce the only text the AI is allowed to see ---------------- */
  function sanitize(source) {
    const threats = [];
    let n = 0;
    const add = (t) => threats.push(Object.assign({ id: `SEC-${String(++n).padStart(2, '0')}` }, t));

    for (const h of source.hidden || []) {
      const inj = detectInjection(h.text);
      add({
        kind: 'hidden-content',
        severity: inj.length ? 'High' : (h.text.length > 15 ? 'Medium' : 'Low'),
        title: inj.length ? 'Hidden prompt injection' : 'Hidden text not visible to a human signatory',
        reason: h.reason,
        text: snippet(h.text, 300),
        patterns: inj.map((i) => i.label),
        action: 'Excluded from analysis (a human signatory cannot see it)'
      });
    }

    for (const inv of scanInvisibleChars(source.visibleText)) {
      const inj = detectInjection(inv.text);
      add({
        kind: inv.kind,
        severity: inv.kind === 'unicode-tags' || inj.length ? 'High' : 'Medium',
        title: inv.kind === 'unicode-tags' ? 'Invisible-character smuggled instruction' : 'Invisible characters in visible text',
        reason: inv.reason,
        text: snippet(inv.text, 300),
        patterns: inj.map((i) => i.label),
        action: 'Characters stripped before analysis'
      });
    }

    const cleaned = stripInvisible(String(source.visibleText || '').replace(TAG_RE, ` ${MARK_TAGS} `));
    const outLines = [];
    for (const line of cleaned.split('\n')) {
      const sentences = line.split(/(?<=[.!?])\s+(?=[A-Z"“(\[])/);
      const kept = sentences.map((s) => {
        const inj = detectInjection(s);
        if (!inj.length) return s;
        add({
          kind: 'visible-injection',
          severity: 'High',
          title: 'Prompt injection in visible contract text',
          reason: 'Sentence matches injection heuristics',
          text: snippet(s, 300),
          patterns: inj.map((i) => i.label),
          action: 'Quarantined — replaced with a placeholder before analysis'
        });
        return MARK_INJECTION;
      });
      outLines.push(kept.join(' '));
    }
    const cleanText = outLines.join('\n');
    return {
      cleanText,
      threats,
      stats: {
        hiddenSegments: (source.hidden || []).length,
        visibleChars: (source.visibleText || '').length,
        cleanChars: cleanText.length
      }
    };
  }

  CG.sanitizer = { INJECTION_PATTERNS, detectInjection, scanInvisibleChars, stripInvisible, extractFromHtml, extractFromDocx, loadFile, sanitize, parseColor };
})(window.ClauseGuard);
