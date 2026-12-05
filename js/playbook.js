/* ClauseGuard — Master Compliance Playbook (machine-checkable).
 * Each policy carries: the human-readable requirement (also sent to Gemini), a topic matcher,
 * a deterministic check that returns issues with the exact hops it relied on, and drop-in compliant language.
 */
window.ClauseGuard = window.ClauseGuard || {};
(function (CG) {
  'use strict';
  const { durations, percentPerMonth, snippet } = CG.util;
  const { termRegex } = CG.parser;

  const defHops = (ctx) => ctx.hops.filter((h) => h.type === 'definition');
  const linkHops = (ctx) => ctx.hops.filter((h) => h.type === 'override' || h.type === 'subject-to' || h.type === 'crossref');
  const fmtDur = (d) => `${d.value} ${d.unit}${d.value === 1 ? '' : 's'}`;
  const NEGATED = /\b(shall not apply|does not apply|will not apply|not apply to|except(?:ing)?|excluding|exclusion of|other than)\b/i;
  const PERSONAL_RE = /(identifier|ip address|device|personal|behaviou?ral|email|location|biometric)/i;

  /* The playbook is a second document with its own definitions: contract terms are resolved AGAINST it (cross-document hops). */
  const GLOSSARY = [
    { id: 'PB-D1', term: 'Personal Data', text: 'any information relating to an identified or identifiable natural person, including names, end-user identifiers, IP addresses, device identifiers, location data and behavioural or usage analytics — whatever label a contract gives it.' },
    { id: 'PB-D2', term: 'Security Incident', text: 'any actual or reasonably suspected unauthorised access to, or loss, disclosure or alteration of, Customer data or Personal Data.' },
    { id: 'PB-D3', term: 'Customer Data', text: 'all data that Customer or its end users provide to, or that is generated through use of, a vendor\'s services, including Personal Data.' },
    { id: 'PB-D4', term: 'Fees', text: 'the total fees paid or payable by Customer under the agreement in the relevant period.' }
  ];
  const RUBRIC = {
    High: 'a hard playbook requirement is breached with material financial, legal, regulatory or data-protection exposure — must be fixed before signature',
    Medium: 'a deviation from the playbook standard that must be negotiated',
    Low: 'a minor or administrative deviation'
  };
  const defOf = (d) => ({ type: 'definition', term: d.term, clauseId: d.clauseId, text: d.text });
  function pbHop(id, label) {
    const g = GLOSSARY.find((x) => x.id === id);
    return { type: 'playbook', clauseId: id, term: g.term, text: g.text, label: label || `Cross-document hop → Playbook ${id} defines "${g.term}" as ${g.text}` };
  }

  const PLAYBOOK = {
    name: 'Acme Retail Ltd. — Master Vendor Compliance Playbook',
    version: '3.2',
    glossary: GLOSSARY,
    rubric: RUBRIC,
    policies: [
      {
        id: 'POL-01', title: 'Limitation of Liability', category: 'Financial',
        requirement: 'Vendor\'s aggregate liability cap must be at least 12 months of fees paid or payable. Breaches of data protection or confidentiality, indemnities, gross negligence and wilful misconduct must be excluded from the cap. Vendor may not exclude liability for loss of Customer data caused by its breach.',
        topic: /\b(liab\w*|limitation)\b/i,
        check(ctx) {
          const issues = [];
          const cl = ctx.clause.text;
          // A clause is about the liability cap if it says so, or if it points (hop) to a clause that does.
          const capHops = linkHops(ctx).filter((h) => /liab/i.test(h.text));
          if (!/liab/i.test(cl) && !capHops.length) return issues;
          if (/liab/i.test(cl) && /(not exceed|limited to|capped at|maximum|in aggregate)/i.test(cl)) {
            const viaDef = defHops(ctx).find((h) => durations(h.text).some((d) => (d.unit === 'month' || d.unit === 'year') && d.hours < 12 * 730));
            const own = durations(cl).find((d) => (d.unit === 'month' || d.unit === 'year') && d.hours < 12 * 730);
            const d = own || (viaDef && durations(viaDef.text).find((x) => x.hours < 12 * 730));
            if (d) {
              issues.push({
                key: 'cap-amount', severity: 'High',
                violation: `The liability cap is effectively only ${fmtDur(d)} of fees${viaDef && !own ? ` — hidden inside the defined term "${viaDef.term}" (Clause ${viaDef.clauseId})` : ''}. Policy requires a cap of at least 12 months of fees.`,
                used: viaDef && !own ? [viaDef] : [],
                finding: `Cap = ${fmtDur(d)} of fees < 12 months required`
              });
            }
          }
          if (/(appl\w*|includ\w*|extend\w*)\b[^.]{0,90}\b(data protection|confidential\w*|security incident|indemn\w*|section\s+\d+\s*\((?:data|confidential))/i.test(cl) && !NEGATED.test(cl)) {
            issues.push({
              key: 'carve-outs', severity: 'High',
              violation: `${capHops.length ? `Clause ${ctx.clause.id} takes the liability cap in Clause ${capHops[0].clauseId} and expressly extends it` : 'The cap is expressly extended'} to data-protection and confidentiality breaches${ctx.hops.some((h) => h.type === 'section-ref') ? ` (${ctx.hops.filter((h) => h.type === 'section-ref').map((h) => h.text).join('; ')})` : ''}. Policy requires these to be carved out of (uncapped by) the limitation.`,
              used: linkHops(ctx).concat(ctx.hops.filter((h) => h.type === 'section-ref')),
              finding: 'Mandatory carve-outs pulled inside the cap'
            });
          }
          if (/no event[^.]{0,80}liab\w*[^.]{0,80}(loss of data|data loss|loss of[^.]{0,20}data)/i.test(cl)) {
            issues.push({
              key: 'data-loss', severity: 'High',
              violation: 'Vendor excludes all liability for loss of Customer data. Policy forbids excluding liability for data loss caused by Vendor\'s breach.',
              used: [], finding: 'Total exclusion of data-loss liability'
            });
          }
          return issues;
        },
        remedy: 'Vendor\'s total aggregate liability arising out of or relating to this Agreement shall not exceed the total fees paid or payable by Customer in the twelve (12) months preceding the event giving rise to the claim. This limitation shall not apply to (a) breach of the Data Protection or Confidentiality obligations, (b) Vendor\'s indemnification obligations, (c) loss of or damage to Customer data caused by Vendor\'s breach, or (d) gross negligence, fraud or wilful misconduct.'
      },
      {
        id: 'POL-02', title: 'Indemnification', category: 'Legal',
        requirement: 'Vendor must indemnify Customer against third-party IP-infringement claims and claims arising from Vendor\'s breach of data-protection obligations. Customer indemnities must be limited to Customer\'s own breach of law; broad one-sided indemnities in favour of Vendor are prohibited.',
        topic: /\bindemnif/i,
        check(ctx) {
          const cl = ctx.clause.text;
          if (/\bcustomer shall[^.]{0,30}indemnif/i.test(cl) && /(any and all|all claims|arising (?:out of|from) customer'?s use)/i.test(cl)) {
            return [{ key: 'one-sided', severity: 'High', violation: 'Customer gives Vendor an unlimited indemnity for "any and all claims" arising from ordinary use of the Services. Policy prohibits broad one-sided indemnities in Vendor\'s favour.', used: [], finding: 'One-sided, uncapped Customer indemnity' }];
          }
          return [];
        },
        missing(doc) {
          if (doc.clauses.some((c) => /\bvendor shall[^.]{0,40}(defend|indemnif)/i.test(c.text))) return null;
          const related = doc.clauses.filter((c) => /indemnif/i.test(c.text)).map((c) => c.id);
          return { key: 'missing-vendor-indemnity', severity: 'High', violation: 'The agreement contains no Vendor indemnity for IP infringement or data-protection breaches — a mandatory protection under the playbook.', related, finding: 'Required Vendor indemnity is absent' };
        },
        remedy: 'Vendor shall defend, indemnify and hold harmless Customer and its affiliates against any third-party claim (a) alleging that the Services or Deliverables infringe any intellectual property right, or (b) arising from Vendor\'s breach of its data protection or security obligations. Customer shall indemnify Vendor only against third-party claims arising from Customer\'s violation of applicable law.'
      },
      {
        id: 'POL-03', title: 'Data Use & Personal Data', category: 'Data Protection',
        requirement: 'Vendor may process personal data (including end-user identifiers, IP addresses and device data) only to provide the Services and only on Customer\'s documented instructions. Selling, commercialising or sharing any data relating to Customer or its end users with third parties is prohibited.',
        topic: /\bdata\b/i,
        check(ctx) {
          const cl = ctx.clause.text;
          const permits = /\b(may|can|is entitled to|shall be entitled to|has the right to|reserves the right to)\b[^.]{0,70}\b(sell|commerciali[sz]e|monetis|monetiz|license|licence|share)\w*/i.test(cl) || /\bfor any purpose\b/i.test(cl);
          if (!permits || !/(sell|commerciali|monetis|monetiz|any purpose|third[- ]party)/i.test(cl)) return [];
          const personal = defHops(ctx).find((h) => PERSONAL_RE.test(h.text));
          const used = personal ? [personal, pbHop('PB-D1', `Cross-document hop → Playbook PB-D1 defines "Personal Data" to include end-user identifiers, IP addresses and device data, so the contract's "${personal.term}" IS Personal Data under the playbook, whatever the contract calls it.`)] : [];
          let excl = null;
          if (personal) {
            excl = ctx.doc.definitions.find((d) => d.term !== personal.term && /exclud/i.test(d.text) && termRegex(personal.term).test(d.text));
            if (excl) used.push({ type: 'definition', term: excl.term, clauseId: excl.clauseId, text: excl.text, depth: 2, label: `Resolved exclusion → Clause ${excl.clauseId} defines "${excl.term}" but EXCLUDES "${personal.term}" from it: "${snippet(excl.text, 140)}"` });
          }
          const guard = excl && ctx.doc.clauses.find((c) => c.id !== ctx.clause.id && termRegex(excl.term).test(c.text) && /\b(only|solely)\b/i.test(c.text));
          if (guard) used.push({ type: 'crossref', clauseId: guard.id, text: guard.text });
          let v = `Clause ${ctx.clause.id} lets Vendor sell / commercialise ${personal ? `"${personal.term}"` : 'data'} for any purpose and share it with third parties.`;
          if (personal) v += ` Multi-hop: "${personal.term}" is defined in Clause ${personal.clauseId} to include end-user identifiers, IP addresses and device data — Personal Data under Playbook PB-D1.`;
          if (excl) v += ` Clause ${excl.clauseId} then carves "${personal.term}" out of "${excl.term}", so ${guard ? `the processing restriction in Clause ${guard.id}` : 'the contract\'s data protections'} silently do not apply.`;
          v += ' Policy prohibits any sale or third-party sharing of such data.';
          return [{ key: 'sale', severity: 'High', violation: v, used, finding: 'Personal data can be sold via a definitional loophole' }];
        },
        remedy: 'Vendor shall process Customer Data and any data relating to Customer\'s end users (including usage data, identifiers, IP addresses and device information) solely to provide the Services and only on Customer\'s documented instructions. Vendor shall not sell, license, commercialise or disclose such data to any third party. Aggregated statistics may be used only if fully anonymised and not attributable to Customer or any individual.'
      },
      {
        id: 'POL-04', title: 'Security Breach Notification', category: 'Data Protection',
        requirement: 'Vendor must notify Customer of any security incident affecting Customer data without undue delay and in any event within 72 hours of becoming aware of it. No clause may extend, delay or condition this deadline.',
        topic: /\bnotif/i,
        check(ctx) {
          const cl = ctx.clause.text;
          if (!/(security incident|breach|unauthori[sz]ed access)/i.test(cl)) return [];
          const own = durations(cl).map((d) => Object.assign({ where: ctx.clause.id }, d));
          const linked = linkHops(ctx).filter((h) => /notif/i.test(h.text));
          const fromLinks = [];
          linked.forEach((h) => durations(h.text).forEach((d) => fromLinks.push(Object.assign({ where: h.clauseId, hop: h }, d))));
          const late = own.concat(fromLinks).filter((d) => d.hours > 72);
          const cond = [cl].concat(linked.map((h) => h.text)).find((t) => /(after|following|upon)\b[^.]{0,40}\b(complet|conclu|finish)\w*\b[^.]{0,40}\binvestigat/i.test(t));
          const issues = [];
          if (late.length || cond) {
            const worst = late.sort((a, b) => b.hours - a.hours)[0];
            let v = '';
            const ownOk = own.some((d) => d.hours <= 72);
            if (worst && worst.where !== ctx.clause.id && ownOk) v = `Clause ${ctx.clause.id} appears compliant (72 hours), but it is ${worst.hop.type === 'override' ? 'overridden by' : 'made subject to'} Clause ${worst.where}, which extends the deadline to ${fmtDur(worst)}.`;
            else if (worst) v = `The notification deadline is ${fmtDur(worst)}${worst.where !== ctx.clause.id ? ` (via Clause ${worst.where})` : ''}.`;
            if (cond) v += ' The clock only starts after Vendor "completes its internal investigation" — an open-ended condition Vendor controls.';
            v += ' Policy requires notice within 72 hours with no conditions or extensions.';
            issues.push({ key: 'deadline', severity: 'High', violation: v.trim(), used: linked, finding: worst ? `Effective deadline ${fmtDur(worst)} > 72 hours` : 'Deadline made conditional' });
          }
          // Scope: does the defined trigger silently exclude personal data? (4 hops + cross-document)
          const trig = defHops(ctx).find((h) => /incident|breach/i.test(h.term));
          if (trig) {
            const container = ctx.doc.definitions.find((d) => d.term !== trig.term && termRegex(d.term).test(trig.text));
            const m = container && /exclud\w*\s+(?:all\s+|any\s+)?(?:the\s+)?["“]?([A-Z][A-Za-z]*(?:\s+[A-Z][A-Za-z]*)*)/.exec(container.text);
            const excluded = m && ctx.doc.definitions.find((d) => d.term === m[1]);
            if (excluded && PERSONAL_RE.test(excluded.text)) {
              issues.push({
                key: 'scope', severity: 'High',
                violation: `Clause ${ctx.clause.id} only requires notice of a "${trig.term}", which Clause ${trig.clauseId} limits to "${container.term}". Clause ${container.clauseId} excludes "${excluded.term}" from "${container.term}", and Clause ${excluded.clauseId} shows "${excluded.term}" contains end-user identifiers, IP addresses and device data — Personal Data under Playbook PB-D1. Net effect: a breach of end users' personal data never triggers ANY notification duty. Policy (and Playbook PB-D2) requires notice of any incident affecting Customer data or Personal Data.`,
                used: [trig, defOf(container), defOf(excluded), pbHop('PB-D1'), pbHop('PB-D2')],
                finding: 'Personal-data breaches fall outside the notification duty (4-hop definitional gap)'
              });
            }
          }
          return issues;
        },
        remedy: 'Vendor shall notify Customer in writing without undue delay, and in any event within seventy-two (72) hours, after becoming aware of any Security Incident, and shall provide all information reasonably required for Customer to meet its legal obligations. No other provision of this Agreement shall extend or condition this obligation.'
      },
      {
        id: 'POL-05', title: 'Data Residency', category: 'Data Protection',
        requirement: 'Customer personal data must be stored and processed in India, or in another jurisdiction approved in advance in writing by Customer.',
        topic: /\b(stored|processed|hosted|located|transferred)\b/i,
        check(ctx) {
          const cl = ctx.clause.text;
          if (!/(countr|jurisdiction|region|location|outside|anywhere|territor)/i.test(cl)) return [];
          if (/\bindia\b/i.test(cl) && !/any countr/i.test(cl)) return [];
          return [{ key: 'residency', severity: 'Medium', violation: 'Customer data may be stored and processed in any country where Vendor or its subcontractors operate. Policy requires processing in India unless Customer approves another jurisdiction in writing.', used: [], finding: 'Unrestricted cross-border data transfer' }];
        },
        remedy: 'Vendor shall store and process Customer Data only in India. Any transfer of Customer Data outside India requires Customer\'s prior written approval and appropriate contractual safeguards.'
      },
      {
        id: 'POL-06', title: 'Confidentiality Survival', category: 'Legal',
        requirement: 'Confidentiality obligations must survive for at least five (5) years after termination, and indefinitely for trade secrets.',
        topic: /\bconfidential/i,
        check(ctx) {
          const ds = durations(ctx.clause.text).filter((d) => d.unit === 'year' || d.unit === 'month');
          if (!ds.length) return [];
          const max = ds.sort((a, b) => b.hours - a.hours)[0];
          if (max.hours >= 5 * 8760) return [];
          return [{ key: 'survival', severity: 'Medium', violation: `Confidentiality survives only ${fmtDur(max)} after termination. Policy requires at least five (5) years (indefinitely for trade secrets).`, used: [], finding: `${fmtDur(max)} < 5 years` }];
        },
        missing(doc) {
          return doc.clauses.some((c) => /confidential/i.test(c.text)) ? null : { key: 'missing', severity: 'Medium', violation: 'No confidentiality obligation found in the agreement.', related: [], finding: 'Confidentiality clause absent' };
        },
        remedy: 'The obligations in this Confidentiality section shall survive termination or expiry of this Agreement for five (5) years, and indefinitely with respect to trade secrets.'
      },
      {
        id: 'POL-07', title: 'Intellectual Property Ownership', category: 'Legal',
        requirement: 'Customer must own all deliverables and work product created specifically for Customer. Vendor may retain its pre-existing IP but must grant Customer a perpetual licence to use it.',
        topic: /\b(deliverables?|work product|intellectual property|title and interest)\b/i,
        check(ctx) {
          const cl = ctx.clause.text;
          if (/\bcustomer shall own\b/i.test(cl)) return [];
          if (!(/\bvendor\b[^.]{0,30}\b(?:shall|will)?\s*own\b/i.test(cl) || /\bvendor\b[^.]{0,40}right, title and interest/i.test(cl))) return [];
          return [{ key: 'ownership', severity: 'High', violation: `Vendor takes ownership of all Deliverables, "including any Deliverables developed specifically for Customer".${defHops(ctx).length ? ` "${defHops(ctx)[0].term}" (Clause ${defHops(ctx)[0].clauseId}) covers everything Vendor creates while performing the Services.` : ''} Policy requires Customer to own bespoke work product.`, used: defHops(ctx), finding: 'Vendor owns Customer-specific work product' }];
        },
        remedy: 'Customer shall own all right, title and interest in and to all Deliverables created specifically for Customer under this Agreement. Vendor retains ownership of its pre-existing intellectual property and hereby grants Customer a perpetual, irrevocable, royalty-free licence to use it as incorporated in the Deliverables.'
      },
      {
        id: 'POL-08', title: 'Termination Rights', category: 'Commercial',
        requirement: 'Customer must be able to terminate for convenience on no more than 30 days\' notice, without paying fees beyond services already rendered.',
        topic: /\bterminat/i,
        check(ctx) {
          const cl = ctx.clause.text;
          const noConv = /\bcustomer\b[^.]{0,20}\b(may not|shall not|cannot|is not entitled to)\b[^.]{0,30}\bterminat[^.]{0,40}convenience/i.test(cl);
          const lockIn = /remainder of the (?:term|initial term)[^.]{0,60}(due|payable)|(due|payable)[^.]{0,60}remainder of the (?:term|initial term)/i.test(cl);
          if (!noConv && !lockIn) return [];
          const parts = [];
          if (noConv) parts.push('Customer is expressly denied any right to terminate for convenience');
          if (lockIn) parts.push('early termination for any reason accelerates all remaining Fees for the full term');
          return [{ key: 'convenience', severity: noConv && lockIn ? 'High' : 'Medium', violation: `${parts.join(', and ')}. Policy requires a termination-for-convenience right on ≤ 30 days' notice without penalty.`, used: [], finding: noConv && lockIn ? 'No exit + full-term fee acceleration' : 'Restricted exit rights' }];
        },
        missing(doc) {
          if (doc.clauses.some((c) => /\bcustomer may terminate[^.]{0,80}convenience/i.test(c.text))) return null;
          if (doc.clauses.some((c) => /\bcustomer\b[^.]{0,20}\b(may not|shall not|cannot)\b[^.]{0,30}terminat[^.]{0,40}convenience/i.test(c.text))) return null; // already reported as a conflict
          return { key: 'missing', severity: 'Medium', violation: 'The agreement gives Customer no right to terminate for convenience.', related: doc.clauses.filter((c) => /terminat/i.test(c.text)).map((c) => c.id), finding: 'Termination for convenience absent' };
        },
        remedy: 'Customer may terminate this Agreement, in whole or in part, for convenience on thirty (30) days\' written notice to Vendor. Customer\'s only liability upon such termination shall be payment for Services properly performed up to the effective date of termination.'
      },
      {
        id: 'POL-09', title: 'Auto-Renewal & Price Increases', category: 'Commercial',
        requirement: 'Auto-renewal is permitted only if the non-renewal notice window is at least 60 days. Renewal price increases are capped at 5% per year.',
        topic: /\b(renew)/i,
        check(ctx) {
          const cl = ctx.clause.text;
          const issues = [];
          if (/(automatic\w*\s+renew|auto-?renew)/i.test(cl)) {
            const seg = (/notice[^.]{0,160}/i.exec(cl) || [''])[0];
            let ds = durations(seg).filter((d) => !/term/i.test(seg.slice(d.index + d.raw.length, d.index + d.raw.length + 6)));
            let via = null;
            if (!ds.length) {
              via = defHops(ctx).find((h) => termRegex(h.term).test(seg) && durations(h.text).length);
              if (via) ds = durations(via.text);
            }
            const short = ds.find((d) => d.hours < 60 * 24);
            if (short) {
              issues.push({ key: 'notice', severity: 'Medium', violation: `The non-renewal notice window is only ${fmtDur(short)}${via ? ` — concealed in the defined term "${via.term}" (Clause ${via.clauseId})` : ''}. Policy requires at least 60 days to opt out of auto-renewal.`, used: via ? [via] : [], finding: `Opt-out window ${fmtDur(short)} < 60 days` });
            }
          }
          if (/increase[^.]{0,60}(sole discretion|at its discretion|without (?:limit|cap)|any amount)/i.test(cl)) {
            issues.push({ key: 'price', severity: 'Medium', violation: 'Vendor may raise Fees on renewal "at its sole discretion" with no cap. Policy caps renewal increases at 5% per year.', used: [], finding: 'Uncapped renewal price increase' });
          }
          return issues;
        },
        remedy: 'This Agreement shall renew for successive twelve (12) month terms unless either party gives notice of non-renewal at least sixty (60) days before the end of the then-current term. Any fee increase on renewal shall not exceed five percent (5%) over the fees for the preceding term and requires ninety (90) days\' prior written notice.'
      },
      {
        id: 'POL-10', title: 'Payment Terms', category: 'Financial',
        requirement: 'Payment terms must be at least Net 45 days from receipt of a valid invoice. Late-payment interest may not exceed 1% per month.',
        topic: /\b(invoices?|payments?|pay|paid|overdue|late|interest)\b/i,
        check(ctx) {
          const cl = ctx.clause.text;
          const issues = [];
          if (/\b(within|net)\b/i.test(cl)) {
            const net = /\bnet\s*(\d{1,3})\b/i.exec(cl);
            const days = net ? [{ value: parseInt(net[1], 10), unit: 'day', hours: parseInt(net[1], 10) * 24 }] : durations(cl).filter((d) => d.unit === 'day');
            const short = days.find((d) => d.value < 45);
            if (short && /\b(invoices?|pay)\b/i.test(cl)) issues.push({ key: 'net', severity: 'Low', violation: `Invoices are payable within ${fmtDur(short)}. Policy requires payment terms of at least Net 45.`, used: [], finding: `Net ${short.value} < Net 45` });
          }
          const pct = percentPerMonth(cl);
          if (pct && pct.perMonth > 1) issues.push({ key: 'interest', severity: 'Low', violation: `Late-payment interest of ${pct.raw} exceeds the 1% per month maximum.`, used: [], finding: `${pct.raw} > 1% per month` });
          return issues;
        },
        remedy: 'Customer shall pay undisputed amounts within forty-five (45) days of receipt of a valid invoice. Overdue undisputed amounts may accrue interest at the lesser of 1% per month or the maximum rate permitted by law.'
      },
      {
        id: 'POL-11', title: 'Subcontracting', category: 'Operational',
        requirement: 'Vendor may not subcontract any obligation without Customer\'s prior written consent and remains fully liable for its subcontractors.',
        topic: /\bsubcontract/i,
        check(ctx) {
          const cl = ctx.clause.text;
          if (/\bmay\b[^.]{0,40}subcontract[^.]{0,90}without[^.]{0,30}(notice|consent|approval)/i.test(cl) || /\bmay\b[^.]{0,40}subcontract[^.]{0,40}(at its discretion|freely)/i.test(cl)) {
            return [{ key: 'consent', severity: 'Medium', violation: 'Vendor may subcontract any part of the Services without notice to or consent from Customer. Policy requires prior written consent and full Vendor liability for subcontractors.', used: [], finding: 'Unrestricted subcontracting' }];
          }
          return [];
        },
        remedy: 'Vendor shall not subcontract any of its obligations without Customer\'s prior written consent. Vendor remains fully responsible for the acts and omissions of its subcontractors and shall flow down obligations no less protective than this Agreement.'
      },
      {
        id: 'POL-12', title: 'Audit Rights', category: 'Regulatory',
        requirement: 'Customer and its regulators must be able to audit Vendor\'s compliance at least annually on 30 days\' notice.',
        topic: /\b(audit|inspect)/i,
        check(ctx) {
          const cl = ctx.clause.text;
          if (/\b(not be subject to|no right to|waives?|shall not (?:permit|allow))\b[^.]{0,30}\b(audit|inspect)/i.test(cl)) {
            const reg = /regulator/i.test(cl);
            return [{ key: 'excluded', severity: reg ? 'High' : 'Medium', violation: `Vendor excludes all audit and inspection rights${reg ? ', including by Customer\'s regulators — a regulatory non-compliance risk' : ''}. Policy requires annual audit rights for Customer and its regulators.`, used: [], finding: reg ? 'Audit rights excluded, incl. regulators' : 'Audit rights excluded' }];
          }
          return [];
        },
        missing(doc) {
          return doc.clauses.some((c) => /\b(audit|inspect)/i.test(c.text)) ? null : { key: 'missing', severity: 'Medium', violation: 'No audit right for Customer or its regulators.', related: [], finding: 'Audit clause absent' };
        },
        remedy: 'Customer, its auditors and any regulator with jurisdiction over Customer may audit Vendor\'s compliance with this Agreement once in any twelve (12) month period (or at any time if required by a regulator) on thirty (30) days\' written notice.'
      },
      {
        id: 'POL-13', title: 'Governing Law & Jurisdiction', category: 'Legal',
        requirement: 'The agreement must be governed by the laws of India, with exclusive jurisdiction of the courts at Bengaluru, Karnataka.',
        topic: /\b(governed by|governing law|laws of)\b/i,
        check(ctx) {
          const cl = ctx.clause.text;
          if (/\bindia\b/i.test(cl)) return [];
          const where = (/laws of (?:the )?([A-Z][A-Za-z ,]{2,50}?)(?:,|\.|\s+and\b)/.exec(cl) || [])[1] || 'a foreign jurisdiction';
          return [{ key: 'law', severity: 'Medium', violation: `Governed by the laws of ${where.trim()} with foreign exclusive jurisdiction. Policy requires Indian law and the courts at Bengaluru.`, used: [], finding: `Foreign governing law (${where.trim()})` }];
        },
        remedy: 'This Agreement shall be governed by the laws of India. The courts at Bengaluru, Karnataka shall have exclusive jurisdiction over any dispute arising out of or in connection with this Agreement.'
      },
      {
        id: 'POL-14', title: 'Amendments', category: 'Legal',
        requirement: 'Amendments are valid only if in writing and signed by both parties. Unilateral changes (e.g. by posting on a website) are prohibited.',
        topic: /\b(amend|modif|revis|chang)\w*/i,
        check(ctx) {
          const cl = ctx.clause.text;
          if (/(posting|post\w*)[^.]{0,50}(website|web site|online|url|portal)/i.test(cl) || /\b(may|can)\s+(amend|modify|change|update)[^.]{0,40}(at any time|sole discretion|without (?:notice|consent))/i.test(cl) || /continued use[^.]{0,60}accept/i.test(cl)) {
            return [{ key: 'unilateral', severity: 'High', violation: 'Vendor can rewrite the agreement at any time by posting new terms online, with "continued use" deemed acceptance — this silently nullifies every other protection in the contract. Policy requires signed written amendments.', used: [], finding: 'Unilateral amendment right' }];
          }
          return [];
        },
        remedy: 'No amendment or variation of this Agreement shall be effective unless it is in writing and signed by authorised representatives of both parties. Terms posted on any website shall not apply to Customer.'
      }
    ]
  };

  function playbookToText(pb) {
    const out = [`${pb.name} (v${pb.version})`, '', 'GLOSSARY (apply these definitions to the contract\'s terms, whatever the contract calls them):'];
    (pb.glossary || []).forEach((g) => out.push(`${g.id} "${g.term}": ${g.text}`));
    out.push('', 'SEVERITY RUBRIC:');
    Object.keys(pb.rubric || {}).forEach((k) => out.push(`${k}: ${pb.rubric[k]}`));
    out.push('', 'POLICIES:');
    pb.policies.forEach((p) => out.push(`${p.id} — ${p.title} [${p.category}]: ${p.requirement}`));
    return out.join('\n');
  }

  function playbookToMarkdown(pb) {
    const out = [`# ${pb.name}`, '', `Version ${pb.version}`, '', '## Glossary', ''];
    (pb.glossary || []).forEach((g) => out.push(`- **${g.id} — ${g.term}:** ${g.text}`));
    out.push('', '## Severity rubric', '');
    Object.keys(pb.rubric || {}).forEach((k) => out.push(`- **${k}:** ${pb.rubric[k]}`));
    out.push('', '## Policies', '');
    pb.policies.forEach((p) => out.push(`### ${p.id} — ${p.title} (${p.category})`, '', p.requirement, '', `*Standard compliant language:* ${p.remedy}`, ''));
    return out.join('\n');
  }

  CG.playbook = { DEFAULT: PLAYBOOK, GLOSSARY, RUBRIC, playbookToText, playbookToMarkdown, snippet };
})(window.ClauseGuard);
