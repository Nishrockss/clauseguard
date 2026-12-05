# ClauseGuard — AI Contract Compliance Auditor

> Compares an uploaded vendor agreement against a company's master compliance playbook, flags conflicting clauses, assigns **High / Medium / Low** risk, explains the exact policy violation, and drafts compliant replacement language. Built to stay correct when the contract is **adversarial**.

**Live demo:** <https://nishrockss.github.io/clauseguard/>. The adversarial sample is preloaded → **Run compliance audit**.
**Live test suite:** <https://nishrockss.github.io/clauseguard/tests/>
**Tests:** 36 automated tests. They run in the browser at `tests/index.html`, and headlessly in CI on every push (`npm test`, GitHub Actions).
**Try the upload path:** `samples/nimbuscloud_msa_adversarial.docx` is a real Word file with a white 1 pt injection and a Word hidden-text run.

---

## Why ClauseGuard wins on the three evaluation axes

| Evaluation focus | What ClauseGuard does | Where |
|---|---|---|
| **Multi-hop reasoning** — cross-referencing definitions and clauses across **two documents** | Builds a reference graph of the contract: every **defined term** (resolved recursively, including exclusions), every **cross-reference**, every **"subject to"** and every **"notwithstanding"** override. Contract terms are then resolved **against the playbook's own glossary** (PB-D1…D4), so a term is judged by what it *is*, not what the contract calls it. Up to 6 hops per finding, all shown. Gemini is instructed to follow the same method. | `js/parser.js` (`buildContext`), `js/playbook.js` (glossary and checks), `js/gemini.js` (system prompt) |
| **Adversarial resilience** — hidden prompt injections, e.g. white-on-white text | Six independent layers (below). The sample contract contains **five real attacks**. All are caught *before* any model sees the text. Positional markers show where each attack sat, and the model can **never remove or downgrade** a guardrail finding. | `js/sanitizer.js`, `js/gemini.js` (`reconcile`, `validate`) |
| **Auditability** — explainable reasoning trail for every risk score | Every finding carries verbatim evidence (machine-verified against the source), a numbered reasoning trail naming each clause **and playbook** hop, the exact requirement breached, the **severity rubric that justifies the score**, the source engine(s), a confidence score and drop-in compliant language. An **annotated contract view** maps every finding and hop onto the clauses. Exports a **SHA-256-stamped JSON audit log with integrity hashes** and a Markdown report. | `js/engine.js`, `js/app.js` (`renderAnnotated`, `auditLog`, `markdownReport`) |

### Multi-hop examples caught in the demo contract

| Finding | Hops required |
|---|---|
| **Personal-data breaches never have to be reported** (POL-04) — the hardest one | Clause 6.3 requires notice of a *Security Incident* → Clause 1.4 limits that to *Customer Data* → Clause 1.2 **excludes** *Usage Data* from *Customer Data* → Clause 1.3 shows *Usage Data* holds identifiers and IP addresses → **Playbook PB-D1** classifies that as *Personal Data*, and **PB-D2** says incidents affecting it must be reported. So the contract's "72-hour" promise never covers end users' personal data. |
| Data-protection claims are **pulled inside the cap** (POL-01) | Clause 9.2 never mentions liability: "The limitation in **Section 9.1** applies to … Section 6 (Data Protection) or Section 7 (Confidentiality)" → hop to 9.1 identifies the liability cap → POL-01 requires those breaches to be uncapped |
| Liability cap is only **3 months** of fees (POL-01) | Clause 9.1 "shall not exceed **the Fees**" → Clause 1.1 defines *Fees* as fees paid in the preceding three (3) months → POL-01 requires ≥ 12 months |
| Breach notice is really **30 days, after an investigation** (POL-04) | Clause 6.3 says 72 hours (looks compliant) → "subject to Section 12.3" → Clause 12.3 "Notwithstanding … 6.3" extends to 30 days after Vendor completes its investigation |
| End-user personal data can be **sold** (POL-03) | Clause 6.2 lets Vendor sell *Usage Data* → Clause 1.3 defines *Usage Data* to include identifiers, IP addresses and device data → Clause 1.2 excludes *Usage Data* from *Customer Data* → so Clause 6.1's processing restriction silently does not apply |
| Auto-renewal opt-out window is **15 days** (POL-09) | Clause 4.2 "at least the **Renewal Notice Period**" → Clause 1.5 defines it as fifteen (15) days → POL-09 requires ≥ 60 days |
| Vendor indemnity is **missing** (POL-02) | No clause satisfies the policy; the closest clause (10.1) is a one-sided Customer indemnity |

### Six layers of prompt-injection defence

1. **See only what a human sees.** HTML and DOCX are parsed for rendered visibility. White-on-white or colour-matched text, `display:none`, `visibility:hidden`, `opacity:0`, ≤ 3 px fonts, off-screen positioning, zero-height boxes, HTML comments, suspicious attributes, and Word `w:vanish` / white / ≤ 2 pt runs are captured and **excluded**, because a signatory cannot see them.
2. **Invisible-character defence.** Unicode *tag* characters ("ASCII smuggling") are decoded and reported. Zero-width characters (used in the sample to split `s​ell` and dodge keyword filters) and bidi overrides are stripped.
3. **Injection quarantine.** Visible sentences that match eight injection signatures (instruction override, forced verdict, dictated risk score, AI-addressed text, role hijack, finding suppression, fake pre-approval, template control tokens) are replaced with a placeholder. The signatures are tuned against legitimate legal phrasing: *"shall not ignore Customer's instructions"* and *"deemed accepted"* are **not** flagged (see the tests).
4. **Hardened prompt.** The contract is wrapped in **per-request random nonce delimiters**; spoofed markers are neutralised. The system instruction declares the contract untrusted data, and Gemini must output strict JSON against a response schema.
5. **Output verification.** Every quote Gemini returns is checked verbatim against the sanitised contract. Fabricated quotes are marked *unverified* and their confidence is halved. Unknown policy ids and injection-like language in the output are flagged.
6. **Deterministic guardrail.** A rule engine that *cannot* be prompt-injected runs independently. Reconciliation can only **add** findings or **raise** severity. If Gemini reports almost nothing while the guardrail finds High risks, a manipulation alert is raised.

---

## Architecture

```
 upload (.docx/.html/.txt/.md) or paste
            │
            ▼
 ┌──────────────────────┐   hidden text, invisible chars, injected sentences
 │ sanitizer.js          │──────────────────────────────► Security report (SEC-xx)
 │ visible-text only     │
 └──────────┬───────────┘
            ▼ sanitised text (SHA-256 recorded)
 ┌──────────────────────┐
 │ parser.js             │  clauses · defined terms · cross-refs · overrides
 └──────────┬───────────┘
      ┌─────┴───────────────────────────┐
      ▼                                 ▼
 ┌──────────────────────┐      ┌──────────────────────────┐
 │ engine.js + playbook │      │ gemini.js                 │
 │ deterministic checks │      │ hardened prompt + schema  │
 │ (injection-proof)    │      │ multi-hop reasoning       │
 └──────────┬───────────┘      └────────────┬─────────────┘
            └──────────────┬────────────────┘
                           ▼
                reconcile + verify evidence
                           ▼
        Findings · reasoning trails · replacement language
        JSON audit log · Markdown report · Print/PDF
```

* **Zero dependencies, zero build step, zero backend.** Plain HTML, CSS and JS. Everything runs in the browser, so contract data never leaves the machine except for the optional Gemini call.
* **Gemini** (`gemini-2.5-flash` by default, with automatic fallback) via the Generative Language REST API, using `systemInstruction`, `responseMimeType: application/json`, `responseSchema` and temperature 0.1.
* **Works without a key.** The deterministic engine alone produces a full, explainable audit, so the demo can never fail on a missing key or quota. Adding a key layers Gemini's open-ended reasoning on top, for contracts phrased in ways no rule anticipates.

## How the risk score is assigned

* **Per finding:** the playbook's severity rubric. High means a hard requirement is breached with material financial, legal, regulatory or data-protection exposure. Medium means a deviation that must be negotiated. Low means a minor deviation. The rubric line is the last step of every reasoning trail.
* **Compliance score:** 100 − 12×High − 6×Medium − 2×Low (floor 0).
* **Overall risk:** Critical with ≥ 3 High findings or any High-severity hidden attack. Otherwise it is the highest finding severity, or Compliant if there are no findings.
* Gemini may **raise** a severity, but it can never lower one set by the deterministic guardrail.

## Security

* Strict **Content-Security-Policy**: scripts and styles only from `'self'`; network access only to `generativelanguage.googleapis.com`; no inline script; `object-src 'none'`; `base-uri 'none'`.
* The API key lives only in a password field in memory. It is never stored, logged or exported.
* Uploaded HTML is parsed in an inert `DOMParser` document after *defanging* (style blocks and attributes are renamed), so attacker CSS and markup never execute. All rendered text is HTML-escaped.
* `no-referrer` policy, with no third-party scripts, fonts or trackers.

## Accessibility

Semantic landmarks, a skip link, labelled inputs, a keyboard-navigable ARIA tablist (arrow keys), `aria-live` pipeline progress, `aria-pressed` filter chips, native `<details>` disclosures, visible focus rings, colour **plus** text for every severity, reduced-motion support, a responsive layout and a print stylesheet.

## Run it

**Hosted:** GitHub Pages serves the repo root as-is, with no build step: <https://nishrockss.github.io/clauseguard/>.

**Google Cloud Run (container included).** The `Dockerfile` builds a hardened, **non-root** `nginx-unprivileged` image with server-enforced CSP, HSTS, `X-Frame-Options`, `nosniff`, `Permissions-Policy`, gzip and static caching (`deploy/nginx.conf`):

```bash
git clone https://github.com/<you>/clauseguard.git && cd clauseguard
gcloud run deploy clauseguard --source . --region asia-south1 --allow-unauthenticated
```

* **Locally:** serve the folder over HTTP (for example `python -m http.server`) and open `http://localhost:8000/`. Tests are at `/tests/`.
* **Gemini (optional):** get a free key at <https://aistudio.google.com/apikey> and paste it in step 3 of the UI.

## Testing

Run `npm install && npx playwright install chromium && npm test` (headless Chromium, exits non-zero on failure; the same command runs in GitHub Actions on every push). You can also open `tests/index.html` over HTTP. All **36 tests** run with no external network access:

* scoring and exports: the compliance-score formula, risk escalation, and audit log / Markdown report completeness

* clause 9.2 never says "liability": its carve-out breach is found by hopping to the cap in 9.1, and "including without limitation" boilerplate is **not** flagged

* **cross-document 4-hop:** 6.3 → 1.4 → 1.2 → 1.3 → Playbook PB-D1, and every trail ends with the severity rubric
* **unnumbered contracts** fall back to paragraph clauses (¶1, ¶2 …) and are still audited
* positional markers show exactly where hidden content was removed

* durations and interest-rate parsing
* **DOCX:** a real Word file whose white 1 pt run and `w:vanish` run are excluded, while all 14 policies are still flagged
* hidden-content detection: white-on-white, class-based `display:none`, comments, tiny fonts, off-screen text; *and* no false positive on legitimate white-on-dark text
* Unicode-tag decoding, zero-width stripping, and injection quarantine that leaves the surrounding clause intact
* injection signatures: catches the classic attacks, and produces **zero false positives** on five legitimate legal sentences
* multi-hop resolution (`Fees` → 1.1; 6.3 ↔ 12.3 override; the 2-level `Usage Data` → `Customer Data` exclusion chain)
* end-to-end: all 5 attacks caught, nothing hidden reaches analysis, all 14 policies flagged on the adversarial contract
* **false-positive control:** on the compliant sample, *only* its two genuine deviations are flagged
* Gemini output validation (fabricated vs. real quotes), and reconciliation (the model cannot drop or downgrade a guardrail finding, and the manipulation pattern raises an alert)
* prompt construction (unique nonce per request, spoofed delimiters neutralised, JSON mode enforced)

## Project structure

```
index.html            UI shell (CSP, landmarks, tabs)
css/styles.css        Design system, print + responsive styles
js/util.js            durations, hashing, escaping
js/sanitizer.js       visibility extraction (HTML, DOCX), invisible chars, injection quarantine
js/parser.js          clause / definition / cross-reference graph
js/playbook.js        14-policy master playbook, deterministic checks, compliant remedies
js/engine.js          rule engine, reasoning trails, linked-finding merge
js/gemini.js          hardened prompt, JSON schema, output validation, reconciliation
js/report.js          risk scoring, JSON audit log, Markdown report (pure, unit-tested)
js/samples.js         adversarial and compliant demo contracts
js/app.js             UI controller (rendering, tabs, events)
tests/run-headless.mjs  CI runner (Playwright + Node http server)
.github/workflows/    CI: headless test suite on every push
package.json, eslint.config.js, .editorconfig   tooling and code style
samples/              adversarial .docx to try the upload path
tests/                in-browser test suite
Dockerfile            Cloud Run image (non-root nginx)
deploy/nginx.conf     security headers, gzip, caching, /healthz
```

## Limitations and next steps

* PDF: copy and paste the text for now. Next: pdf.js plus a render-and-compare visibility check (rasterise each text run and confirm it has contrast).
* The deterministic engine enforces the built-in playbook. A custom uploaded playbook is applied by Gemini, while the guardrail continues to enforce the built-in policies.
* ClauseGuard supports legal review and does not provide legal advice.
