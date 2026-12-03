# Engine metrics

Measured numbers, each with the command that produced it. A figure without a
reproduction command does not belong in this file.

---

## Per-layer recall (D1)

**What it answers.** The CVE-replay gate asks *"was this vulnerability
detected?"*. It never asks *"by which analysis layer?"* — and the two answers
diverge sharply enough to change the roadmap.

```bash
cd scanner && npm run bench:layer-recall          # print the matrix
cd scanner && npm run bench:layer-recall:check    # gate against baseline.json
```

**As of the docs-overhaul-era measurement work, the printed matrix and
`docs/SCORECARD.md`'s "Taint-layer recall by language" section both report
two views, not one.** The whole-corpus view below is diluted: the large
majority of this corpus is caught by the pattern/structural layers without
needing taint at all (reproduce with `npm run bench:layer-recall`), so a
near-zero rate for a language here does not by itself mean the taint
engine cannot see that language. The **deep-tier-only** breakout — printed
as a second table by the same command, and as its own section in the
scorecard — is scoped to entries that are *required*, before they can be
committed, to be provably invisible with the deep engine off and detected
with it on. That is the number to quote for taint capability; the
whole-corpus number below is diagnostic context, not the claim.

Deep mode is **forced on for every entry**, unlike the corpus gate, which
enables it only for the 6 `deep`-tier entries. Measuring under the corpus's own
configuration would report the tier layout rather than the engine's capability,
so every entry here gets the maximal chance to be caught by taint. A zero
therefore means the taint engine cannot see the entry — not that it was never
asked. Scoring reuses `corpus-match.js`'s predicate, the same one the gate and
corpus enrolment use.

### Headline number — dataflow-shaped-subset recall (`docs/TAINT_RECALL_80PCT_PRD.md`)

Whole-corpus recall (below) is diluted by families no source→sink walker
could ever catch (hardcoded secrets, weak RNG, timing side-channels, IaC
misconfig, …). The PRD fixed the denominator to just the families a taint
engine can plausibly reach — sqli, xss, cmdi, path-traversal, xxe, ldap,
ssrf, deserialization, open-redirect, response-splitting, xpath,
code-injection, ssti, prototype-pollution (`manifest.family`-based, not a
directory-name heuristic) — and set an 80% target against that subset.

**Result: 115/137 (83.9%)**, `AGENTIC_SECURITY_BLIND_BENCH=1` forced —
target met. (The subset denominator grew from the PRD's original 134 to
137 as genuinely dataflow-shaped entries were enrolled during the PRD's own
work, e.g. `kt-trailing-lambda-pathtraversal-shape`.) By family: code-injection
6/6, ldap-injection 10/10, path-traversal 15/15, response-splitting 8/8,
ssrf 10/10, xpath-injection 8/8, xss 11/11, xxe 10/10, command-injection
18/23, deserialization 5/7, sql-injection 9/13, ssti 1/2, open-redirect 4/8,
insecure-deserialization 0/3, prototype-pollution 0/3.

Per the PRD's §4 Tier 5 gate ("only if Tiers 1–4 fall short of 80%"), Tier 5
(genuine engine depth — container/collection-element taint, k>1 call-string
context, stored/second-order taint) was **not scoped** — the target was met
without it.

> **Update 2026-08-19.** Container/collection-element taint has since landed
> anyway (PRD T3.3; see `scanner/src/dataflow/CLAUDE.md`), and this subset
> figure is **unchanged at 115/137** as a result. That is the expected outcome,
> not a disappointment: the corpus contains no container-shaped entries, which
> is precisely why the target was reachable without Tier 5 in the first place.
> The capability is pinned by `test/container-taint.test.js` rather than by this
> number, and must not be quoted as a recall gain. The remaining 22 misses (deserialization/insecure-deserialization,
open-redirect, sql-injection, ssti, prototype-pollution, and 4 C/C++
command-injection shapes) are documented as candidate future work, not a
blocker.

### Result — 229 entries, Haskell added (re-measured 2026-11-02; the 220-entry rows are the 2026-10-09 measurement)

| language | entries | detected (any layer) | **detected by IR-TAINT** |
|---|---:|---:|---:|
| c# | 21 | 21 (100%) | 13 (62%) |
| c/c++ | 11 | 11 (100%) | 2 (18%) |
| go | 22 | 22 (100%) | 14 (64%) |
| haskell | 9 | 9 (100%) | 9 (100%) |
| java | 25 | 25 (100%) | 13 (52%) |
| js/ts | 38 | 38 (100%) | 22 (58%) |
| kotlin | 21 | 21 (100%) | 10 (48%) |
| php | 23 | 23 (100%) | 15 (65%) |
| python | 32 | 32 (100%) | 21 (66%) |
| ruby | 20 | 20 (100%) | 11 (55%) |
| rust | 5 | 5 (100%) | 5 (100%) |
| json | 1 | 1 (100%) | 0 (0%) |
| terraform | 1 | 1 (100%) | 0 (0%) |
| **total** | **229** | **229 (100%)** | **135 (59%)** |

**2026-11-21, later: header assignment is not response splitting (137 → 135).** The `js-response-setheader` and `py-response-setitem` sinks were removed: Node's `ServerResponse.setHeader` throws on a CR or LF in the value and Django and werkzeug raise on one, so a request value written to a header through them is not a split response (twelve of twelve sampled sites in the Python and TypeScript real-code sets were this shape). The two response-splitting corpus entries are still detected, by the pattern layer, so the corpus gate is unchanged; the taint layer no longer claims them (js/ts 23 → 22, python 22 → 21). A deliberate loss, re-baselined with `npm run bench:layer-recall:update-baseline`.

**2026-11-21: Python call chains keep their sink sites (136 → 137).** The Python frontend states the call a chained callee is built on (`cur.execute(q).fetchall()` carries `cur.execute(q)` as an inner call with its own arguments) and the engine reads it as a sink site at every statement kind, so one Python entry whose sink was reached only through a chained call is now attributed to the taint layer; no language fell. Re-baselined with `npm run bench:layer-recall:update-baseline`.

**2026-11-18: framework models (135 → 136).** The round-five request-source and sink models for common web frameworks (`scanner/src/dataflow/catalog-framework-models.js`, written from framework APIs, not from any corpus or advisory entry) moved js/ts 22 → 23; no language fell. Re-baselined with `npm run bench:layer-recall:update-baseline`.

**2026-11-02: the first real Haskell advisory, and a stricter corpus predicate (134 → 135, 228 → 229 entries).** `deep/hs-keter-unknown-host-xss-HSEC-2024-0001` is
keter's `Keter/Proxy.hs` before and after the upstream fix, unmodified (the `Host` header echoed into an HTML page; the fix escapes it). Four
general engine gaps found on that file are listed in `bench/cve-replay/real-haskell-advisories.md`, with the advisories that could NOT be
replayed and why. The corpus predicate (`scanner/src/posture/corpus-match.js`) now counts neither a finding the engine proved clean
(`proof.verdict` `proven-*`) nor one lowered to `info` on evidence it read (a `guardNote`): the product's own refutations are not detections.
That exposed one wrong catalog entry (`Paths.get` as a path sanitizer, which had java's `CVE-2018-1271` proved clean and still counted;
removed, java stays at 13) and two synthetic Haskell entries whose only finding was lowered as operator-controlled (a command-line argument);
those two now read their input from standard input, the shape they pin unchanged.

**2026-10-09 re-measurement: 122 → 126 (55% → 57%).** Measured by `npm run bench:layer-recall` before and after the
differentiation programme's QA-005/QA-006 engine work (same corpus, same 220 entries, deep mode forced on). Three languages moved and no
language fell: c# 12 → 13 (`CVE-2019-0980-csharp-open-redirect`: an ASP.NET controller action's plain `string` parameter is request-bound with no
attribute, so the taint layer had no source; `ir/implicit-handler-params.js`), go 13 → 14 (`CVE-2019-11538-go-open-redirect`: `http.Redirect` took its
target in an argument position no sink named), php 13 → 15 (`CVE-2022-31626-laravel-sqli`: `$request->input()` was not a source;
`CVE-2019-11539-php-open-redirect`: `header("Location: " . $x)` was reported only as header injection, the static prefix now selects the
open-redirect sink). Each is a development-evidence repair, not a corpus-shaped one; the mechanisms, adversarial variants, benign controls and
ablations are in `docs/guides/engine-mechanism-evidence.md`. Re-baselined deliberately with `npm run bench:layer-recall:update-baseline`.
This gate compares for equality, so a rise had to be recorded here.

**haskell is new** (0 entries → 8, 2026-10-26; 126 → 134 taint-attributed, 57% → 59%, no other language moved). The 8 entries are
`deep/hs-*-shape`: command injection, argument injection, SQL injection, path traversal, SSRF, open redirect, XSS and code injection. They are
**synthetic and self-authored**, not derived from a published advisory (each manifest says so), so 8/8 is a regression net for the Haskell taint
engine, not a recall measurement over real Haskell code. Each was checked to be invisible with deep mode off and detected only by `IR-TAINT` with
it on, which is why they sit in the `deep/` tier; there is no structural fallback layer for Haskell in this corpus. 100% on eight entries is the
number the corpus supports and nothing more. The verdict-flip side of the same work is in `bench/mutation/cases-haskell.mjs`.

**rust is new** (0 → 5, this session): Rust joined the first-class language
set with a hand-rolled IR frontend (`scanner/src/ir/parser-rust.js`, the
`parser-go.js`/`parser-cs.js` pattern) and a full sources/sinks/sanitizers
catalog entry (SQLi, command injection, path traversal, SSRF, open redirect,
log injection, deserialization, resource exhaustion). All 5 corpus entries
(2 `capability/`, 3 `deep/`) score 100% on first measurement because Rust's
web-framework idiom (axum/actix/rocket extractor-typed parameters) routes
almost every request value through the `paramAnnotations` side-channel
directly into a taint source — there is no syntactic/regex fallback layer
for Rust yet (unlike Go/Python/PHP's `*-structural.js` modules), so every
Rust corpus entry is inherently taint-shaped. 100% on 5 entries is not yet
evidence of ecosystem-wide recall; it is the honest number the corpus
supports today, disclosed rather than hedged.

php moved 12 → 13 (SARD_AGENTIC_SECURITY_PRD.md bench work: `$_SESSION`/
`$_ENV` added as PHP taint sources, found via a real, evidence-based error
cluster in the NIST SARD PHP corpus, not a SARD-specific shortcut — see
`bench/sard/IMPLEMENTATION_STATUS.md`). Re-baselined via
`npm run bench:layer-recall:update-baseline` per this gate's equality-check
design (see below) rather than left to drift silently.

**java**, **ruby** and **c#** were all **0 (0%)** on the first run of this
instrument. None was a taint-engine limitation: all three were defects upstream
of it, in the IR — a sync/async mismatch, a regex that crossed a newline, and a
stack overflow. See items 2–4 below.

#### Superseded: the v0.136.3 measurement this table replaced

The previous table recorded **23/210 (11%)** with kotlin at **0 (0%)**, c# 1
(5%), java 1 (4%), php 1 (4%), ruby 1 (5%). It is kept here as the prior
data point rather than deleted, because the delta is the interesting part:
taint-layer attribution rose ~5×, and the "one language still at zero" claim
that framed this whole section is no longer true.

**How it went stale without anyone noticing** is worth recording, because it is
a gate-design lesson rather than an oversight. `npm run bench:layer-recall:check`
compares against `baseline.json` as a **floor** — it fails on a *drop* in
per-language taint counts and says nothing about a rise. So the engine improving
from 31 to 116 attributed entries passed the gate silently, exactly as a
no-change run would, and the published table kept its old numbers. A floor-only
gate cannot tell "unchanged" from "much better", which is precisely the
condition under which a baseline rots.

### What this says

1. **Every first-class language now has non-zero taint-layer recall.** Kotlin
   was the last at zero and is now 10/21 (48%). It was never a defect even then:
   Kotlin IR and assignment lowering both worked, and a servlet-source →
   `executeUpdate` flow produced an IR-TAINT finding
   (`test/kt-taint-flow.test.js`); its corpus entries simply were not
   taint-shaped. The three languages that *were* at zero (java, ruby, c#) each
   had a different upstream defect, and **none** of them was "missing framework
   sources" — the hypothesis this instrument was built to test. The two
   remaining zeros, `json` and `terraform`, are correct: neither is code the
   taint engine can walk.

2. **Java's zero was three stacked defects, now fixed** (0 → 1). The deep path
   called the **sync** `buildProjectIR`, which has no Java branch at all because
   `parseJavaFile` is async — so no `.java` file had ever produced an IR function
   in deep mode, and `buildProjectIRAsync` had zero callers anywhere. Wiring it
   in exposed two more: the CST walker looked for `blockStatement` on a `block`
   node when java-parser nests `block → blockStatements → blockStatement`, so
   every method body lowered to an empty CFG; and `exprFromCst` had no case for
   `primary → primaryPrefix + primarySuffix`, which is how java-parser models
   **every** method call, so `req.getParameter("q")` lowered to a member access
   rather than a call and no Java source or sink could ever match. The Java
   catalog's 7 sources and 15 sinks had never had valid IR to run against.

3. **C#'s zero was a parser crash, now fixed** (0 → 1). `_lowerExpr` had no
   branch for `new Type(...)`, so `new SqlCommand("q" + name, conn)` fell through
   to the string-concat heuristic; the `+` sits inside the parens, so
   `_splitTopLevelPlus` returned the input unchanged and the branch recursed on
   the identical string until the stack overflowed. `buildProjectIR` catches
   per-file, so a hard crash surfaced only as "this file has no IR". It hit **12
   of 21** C# corpus entries — and the catalog already shipped a rule for exactly
   that shape (`cs-sqlcommand`, *"SQL Injection (new SqlCommand with concatenated
   user input)"*) which could never fire. Crashes are now **0**; 11 entries still
   produce no functions for unrelated reasons (method forms the parser does not
   recognise), which is a separate, smaller diagnosis.

4. **Ruby's zero was a parser bug, now fixed.** `DEF_RE`'s `\s*` before the
   optional parameter list matched across the newline, so the computed body
   start landed after the first statement — **every Ruby method silently lost
   its first body statement**, and a single-statement body became empty. In a
   Rails controller that first statement is almost always the `params` read,
   i.e. the taint source. The fixture recorded in `bench/engine-recall/RESULTS.md`
   as producing zero IR-TAINT findings (`params[:c]` → `system(c)`) now produces
   `Command Injection (Kernel.system)`. Corpus taint recall moved 0 → 1; the
   real-world effect is larger than the corpus shows, because the dropped
   statement affected every consumer of the Ruby CFG, not only taint.
5. **The corpus barely exercises the taint engine.** Re-running with the deep
   engine disabled, detection falls only from 210 to **204** — so 204 of 210
   entries would still pass with taint switched off entirely. The corpus is
   overwhelmingly a test of the pattern and structural layers, which is why
   defects of this size survived in it for so long.
6. `bench/engine-recall/RESULTS.md` had already recorded the Ruby case
   (`params[:c]` → `system(c)` producing zero IR-TAINT findings, detected only
   by regex) and stated that end-to-end taint recall was proven only for PHP.
   This instrument generalised that single observation into a per-language
   number, which is what made the Java and Ruby defects findable.

### How the gate behaves

`--check` compares per-language taint counts against
`bench/layer-recall/baseline.json` and fails on any decrease. Both directions
were verified on the run that produced this file:

| experiment | expected | observed |
|---|---|---|
| unchanged engine | pass | **exit 0** |
| baseline claims recall we lack (`python: 99`) | fail | **exit 1** — `python: taint recall 99 → 7` |
| deep engine disabled | fail | **exit 1** — taint 20 → **0 (0%)** |

The middle row matters: a gate that only ever passes proves nothing about the
thing it claims to protect.

### Reading it honestly

<!-- limits-verified: 2026-10-19 -->

- Taint recall is computed over **all** entries for a language, not over the
  detected ones. Dividing by detected would report 100% for a language where
  taint fired once and regex carried the rest.
- A finding with no `parser` is counted as `(unattributed)`, never dropped —
  dropping it would shrink a denominator and flatter the result.
- An entry whose scan throws is **unscored**, not counted as a taint miss.
- The printed table folds low-volume detector labels into `other` and says how
  many it folded; nothing is silently truncated.
- This measures the corpus, which is a curated fixture set. It is a **lower
  bound on the gap**, not an estimate of field recall — the fixtures are small
  and single-purpose, which flatters every layer including taint.

---

## The ten effectiveness metrics

**What it answers.** Did this release make the tool better as a whole, or did one number rise because another fell?
`docs/SCORECARD.md` opens with these ten, each beside the figure from the previous release.

```bash
cd scanner && npm run scorecard                                   # measure and render the section
node scripts/release-check.mjs --only effectiveness-regression     # the release decision
```

| # | Id | What it measures | Leading figure comes from |
| --- | --- | --- | --- |
| 1 | `real-code-recall` | Share of labelled third-party vulnerabilities found | latest finished run under `bench/independent/runs/` |
| 2 | `real-code-precision` | Share of flagged findings on real code that are true | the same run, plus the Haskell, Python and TypeScript real-project baselines |
| 3 | `verdict-flip` | Rewrites keep the verdict, near-misses move it | `bench/mutation/runner.mjs --json` |
| 4 | `regression-integrity` | Known-vulnerable fixtures detected, fixed ones silent, and corpus size | `bench/cve-replay/runner.mjs --json` |
| 5 | `deep-taint-recall` | Taint-shaped entries the dataflow layer attributes | `bench/layer-recall/runner.mjs --json` |
| 6 | `calibration` | Calibration error of reported confidence on held-out labels | `bench/calibration-holdout/labels.jsonl` (absent today) |
| 7 | `verified-fix` | Fix attempts that pass re-scan, tests and attack replay | scorecard strategic metrics, `bench/fix-correctness`, `bench/fix-verification` |
| 8 | `evidence-rate` | Findings that carry corroboration or a resolved introducing commit | scorecard strategic metrics and the self-scan |
| 9 | `finding-resolution` | Findings shown that end up fixed or confirmed, not dismissed | no instrument yet |
| 10 | `cost-repeatability` | Time to first finding, peak memory, identical findings on a repeat scan | `bench/ttff`, `bench/memory`, the scorecard reference scan |

No figures are quoted here: they are in the scorecard, with the run that produced each.

**The rules.**

- A figure belongs to the engine that produced it. One measured more than one minor version behind is printed as
  unmeasured for this engine, with the old figure beside it, and is not compared.
- A metric with no data is `unmeasured` with its reason. A zero denominator is unmeasured, not 0%.
- The release check fails on a regression, and on a measurement that existed in the previous release and is gone,
  unless the version's changelog section has a line `effectiveness-regression(<metric-id>): <reason>`.
- Timing and memory have a 10% band, the independent-population rates half a point, calibration 0.01. Every other
  component compares exactly.
- A component whose figure depends on machine load (today: findings with a resolved introducing commit, which runs
  under a time budget) is reported when it moves and never decides a release.
- An improvement on a metric whose guard has no figure for this engine is reported as unguarded: recall is guarded by
  precision and verdict-flip, precision by recall, the corpus by verdict-flip, taint recall by cost, fixes by precision,
  cost by recall.

**What is still missing.** Metric 9 has no instrument, metric 6 has no held-out set, and metrics 1 and 2 need a run
of the independent population on the current engine. The scorecard states each of these on every release.

---

## Related instruments

| Command | Measures |
|---|---|
| `npm run bench:cve-replay:check` | Detection per corpus entry (any layer), baseline-gated |
| `npm run bench:layer-recall:check` | **Which layer** detected it, per language |
| `npm run bench:mutation:check` | Verdict-flip correctness under metamorphic + adversarial rewrites |
| `npm run bench:self-scan:check` | Per-file finding counts on this repository (precision drift) |

## Haskell and Nix/NixOS

<!-- generated:language-metrics:start -->
Read from `docs/language-support.json` (generated by `bench/language-support/promote.mjs` from the frozen holdout, measured 2026-11-21, node v24.20.0). Targets (PRD section 9.2): precision >= 0.9, recall >= 0.85, F1 >= 0.8, per-family F1 >= 0.8, at least 5 vulnerable and 5 safe holdout cases per family.

**Haskell** (corpus qa001-v2, labels hash 130255408c1a, holdout rollup 5ed6ec7c7d87)

| Capability | Status | Layer | Cases | TP/FP/FN/TN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| sast | supported | sast | 96 | 48/0/0/44 | 100.0% | 100.0% | 100.0% |
| taint | supported | taint | 60 | 30/0/0/30 | 100.0% | 100.0% | 100.0% |
| privacy-lineage | supported | privacy | 90 | 30/0/0/60 | 100.0% | 100.0% | 100.0% |
| auth | supported | sast | NaN | 12/0/0/undefined | 100.0% | 100.0% | 100.0% |

| Capability | Family | TP/FP/FN | F1 |
| --- | --- | --- | --- |
| sast | `weak-password-hash` | 6/0/0 | 100.0% |
| sast | `weak-randomness` | 6/0/0 | 100.0% |
| sast | `resource-limits` | 6/0/0 | 100.0% |
| sast | `parser-safety` | 6/0/0 | 100.0% |
| sast | `sensitive-logging` | 6/0/0 | 100.0% |
| sast | `route-authentication` | 6/0/0 | 100.0% |
| sast | `object-authorization` | 6/0/0 | 100.0% |
| sast | `session-cookie` | 6/0/0 | 100.0% |
| taint | `sql-injection` | 6/0/0 | 100.0% |
| taint | `command-injection` | 6/0/0 | 100.0% |
| taint | `path-traversal` | 6/0/0 | 100.0% |
| taint | `ssrf` | 6/0/0 | 100.0% |
| taint | `html-injection` | 6/0/0 | 100.0% |
| auth | `0` | undefined/undefined/undefined | n/a |
| auth | `1` | undefined/undefined/undefined | n/a |

**Nix and NixOS** (corpus qa001-v2, labels hash 130255408c1a, holdout rollup 5ed6ec7c7d87)

| Capability | Status | Layer | Cases | TP/FP/FN/TN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| config-sast | supported | sast | 132 | 66/0/0/66 | 100.0% | 100.0% | 100.0% |
| config-taint | supported | taint | 12 | 6/0/0/6 | 100.0% | 100.0% | 100.0% |
| privacy-lineage | supported | privacy | 90 | 30/0/0/60 | 100.0% | 100.0% | 100.0% |

| Capability | Family | TP/FP/FN | F1 |
| --- | --- | --- | --- |
| config-sast | `secret-in-store` | 6/0/0 | 100.0% |
| config-sast | `unpinned-source` | 6/0/0 | 100.0% |
| config-sast | `binary-cache-trust` | 6/0/0 | 100.0% |
| config-sast | `trusted-users` | 6/0/0 | 100.0% |
| config-sast | `native-eval` | 6/0/0 | 100.0% |
| config-sast | `sandbox-trust` | 6/0/0 | 100.0% |
| config-sast | `ssh-access` | 6/0/0 | 100.0% |
| config-sast | `service-privilege` | 6/0/0 | 100.0% |
| config-sast | `firewall-exposure` | 6/0/0 | 100.0% |
| config-sast | `privilege-escalation-policy` | 6/0/0 | 100.0% |
| config-sast | `tls-secret-runtime` | 6/0/0 | 100.0% |
| config-taint | `script-interpolation` | 6/0/0 | 100.0% |

Layers are scored independently and a finding of a different family inside a case is counted separately, never as a miss or a hit of the family under test. The corpus is synthetic and template-generated, so these figures describe robustness over those shapes; they are not accuracy on arbitrary real-world code.
<!-- generated:language-metrics:end -->
