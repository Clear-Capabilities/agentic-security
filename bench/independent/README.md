# Independent evaluation population

**This is not the regression corpus, and the two must never be merged.**

`bench/cve-replay/` is a **regression net**: fixtures written by the same people
who write the detectors, admitted only once they score `pre:TP post:TN`, and
gated so nothing regresses. Its detection rate sits at the ceiling *by
construction*. `scripts/corpus-provenance-check.mjs` measured the consequence and
says it plainly — 199 of 201 capability entries are
`synthetic-shape-of-disclosed-cve`, so that corpus cannot support an accuracy
claim no matter how large it grows.

This directory is the other instrument: an **accuracy measurement** over code
this project did not write, labelled by people who have never seen its
detectors.

## Where the labels come from

Entries are mined from published security advisories. For each one:

- the **CWE** is assigned by the advisory database and its maintainers, not by
  us;
- the **fix commit** is the one the upstream project shipped;
- `pre/` is the package containing the changed files at the fix commit's
  **parent**, `post/` is the same scope at the **fix commit** (see "Honest
  limits" for exactly how that scope is chosen).

**Implementation files only.** A fix commit almost always touches the fix *and*
its regression test, and often a rebuilt bundle. Test files, `__tests__/`,
`.d.ts` declarations, `dist/` and `build/` output are excluded from entry
selection: the vulnerability lives in the implementation, and scoring the engine
on a spec file or a generated bundle is a guaranteed miss that looks like a
detection failure. This was measured, not assumed — before the filter, 4 of 12
entries had a test or artifact as their vulnerable file.

So a true positive means: we found the labelled weakness class in real code that
really had it, at the commit where it really existed. Nobody on this side of the
fence chose the file, the bug, or the label.

## What is measured, and how it differs from the regression corpus

| | Regression corpus | This |
|---|---|---|
| Question | did anything break? | how accurate are we? |
| Fixtures | written here | upstream code |
| Labels | written here | third-party |
| Matching | vuln title / family / CWE | **CWE only** |
| Reports | detection + correct-silence rate | precision, recall, F1 |
| Gated in CI | yes, on drift | no — a measurement, not a gate |

**Matching is CWE-only on purpose.** Scoring on this engine's own vocabulary
would grade it against words it chose itself. CWE is the one identifier the
advisory and the engine both speak.

## Scoring

Per entry, over the labelled CWE:

- **TP** — a matching finding in `pre/` (the vulnerable version)
- **FN** — no matching finding in `pre/`
- **FP** — a matching finding in `post/` (the fixed version)
- **TN** — no matching finding in `post/`

Precision `TP/(TP+FP)`, recall `TP/(TP+FN)`, F1 the harmonic mean. Every figure
carries its `{n, d}`.

**An entry that could not be fetched or scanned is UNSCORED**, excluded from
every denominator, and reported by name. It is not a miss. The precedent is
`posture/comparison.js`: an entry a participant could not run is unscored, never
counted against them, because the alternative silently penalises infrastructure
failure as if it were a detection failure.

## Measured result — 2026-08-15 (re-measured; unchanged since 2026-08-09), n=110, 0 unscored

| | Advisory-local (**the claim**) | Wide (diagnostic) |
|---|---|---|
| recall | **12.7%** (14/110) | 33.6% (37/110) |
| precision | **50.0%** (14/28) | 50.0% (37/74) |
| F1 | **0.203** | 0.402 |

By language (advisory-local): JavaScript 4/18, Python 7/57, TypeScript 3/35.

### R16: re-measured 2026-08-15 on engine 0.136.10 — identical to the 2026-08-09 result, byte-for-byte

**This includes Theme A**, not just the themes that landed most recently. `git log` puts Theme A's landing (`553f9a5`, the 9 root-cause fixes: deep-mode-everywhere, the dead-code demotion bug, sanitizer-index/kill fixes, bench-shape leak gating) at 2026-08-12 — three days *after* the 2026-08-09 baseline this RESULT.json records. Every theme in the whole PRD — Theme A (R1–R5), Theme F/R15, Theme B+D (R6/R10/R11), Theme E (R13/R14a/R14b), and Theme C (R8/R9) — landed between the baseline and this re-measurement. This re-run (fresh fetch of all 110 entries, scan state wiped before scoring, run against 0.136.10) reproduces the baseline's every number **exactly** — same TP/FP/FN/TN, same per-language split, same recall for every one of the ~40 individual CWE categories in the full breakdown. Not one of the 110 entries' scored outcomes changed, across the entire PRD.

This matters because Theme A was the plan's own hypothesized dominant lever: its milestone description states "this milestone alone may account for most of the achievable near-term recall gain, since it activates capability that already exists" (deep mode reaching every scan surface it previously didn't). §8 of the PRD names the exact contingency this triggers: *"If the independent-population re-measurement (R16) after M1 shows little movement, the diagnosis that 'deep mode being off is the dominant factor' is wrong or incomplete, and Theme B/C work should be reprioritized ahead of further Theme A polish."* That reprioritization check never happened, because the plan's own specified process — re-measure after M1, again after M2, again after M3 (see `DETECTION_GAP_REMEDIATION_PRD.md` §6) — was not followed; only one measurement was taken, at the very end, after every theme had already landed. That is itself a real process deviation, disclosed here rather than papered over: the milestone gate that was supposed to catch "Theme A isn't the lever we thought" three themes early instead only fires now, after everything shipped.

Reported plainly rather than explained away, but not a total mystery: the independent population's language distribution is JavaScript/Python/TypeScript only (0 Java, C#, Kotlin, PHP, Ruby, or Go entries in these 110). R8/R9 — "the single largest, riskiest item in the whole PRD" per its own plan — could not have moved this benchmark at all, structurally, regardless of how real the underlying fix is; the same corpus-shape mismatch R8's own status entries already document at length for `bench/layer-recall`. That still leaves Theme A, R15, R6/R10/R11/R13/R14a as work that *could* have moved a JS/TS/Python entry, and none of it did — meaning either these fixed shapes don't happen to occur in these particular 110 real-world advisories, or a fix's effect was masked by something else in the same scan (an unrelated FP suppressing the file, a sanitizer-gate demotion, reachability filtering, or one of the hard-drop/severity-mutation mechanisms Theme F's R15 targeted). This measurement cannot distinguish those cases from each other; it can only report that the net observable outcome, entry by entry, did not change across six themes of real, independently-verified fixes. Confirming which explanation applies to which entry — and whether per-milestone re-measurement earlier would have changed how this PRD was sequenced — is future work, not something this single re-run settles.

**Follow-up root-cause audit (2026-08-17):** see
[`docs/INDEPENDENT_POPULATION_ROOT_CAUSE.md`](../../docs/INDEPENDENT_POPULATION_ROOT_CAUSE.md)
for the per-entry breakdown of all 96 false negatives from this
measurement (83 genuine deeper-engine gaps, 6 missing-catalog, 5
corpus-scoping issues, 1 not-actually-a-miss, and exactly 1 real
masked-downstream case — a `rate-limit.js` bug that had silently
discarded every finding that detector ever produced, project-wide,
since it was written), three landed fixes, and the language-coverage
mining that brought java/c#/php/go/ruby off zero (kotlin remains
unmeasurable — no admissible advisory found this pass).

**Quote the advisory-local column.** "Wide" is the same scans scored without
restricting findings to the files the fix commit touched — it asks only whether
the CWE appeared *anywhere* in the package. Over scopes holding up to 1740
findings (median 58) that is close to a lookup of "does this codebase contain
this bug class at all", a question with a much easier yes.

### Why both columns exist

Two corrections landed together: purging the engine's own scan state from the
trees before scoring (an accuracy correction — the engine had been partly
grading its own prior output) and restricting matches to the advisory's files (a
strictness correction in the *harness*). Recall fell from a previously reported
33.6% to 12.7%, and attributing that fall to the wrong cause would have been the
same reasoning error as the contamination, pointed the other way.

The decomposition settles it: **the wide figure is still 33.6%, identical to the
pre-purge number.** So the contamination, though real and worth fixing, was
**not** inflating this measurement. The entire 20.9-point drop is the benchmark
becoming honest about *where* a finding has to be.

That makes 12.7% the true recall, and it always was. It is a low number reported
as a low number — which is the point of owning the instrument rather than
tuning against it.

## Honest limits, stated up front

- **`post/` is not proof of a fix.** It is the upstream fix. A finding there is
  counted as a false positive for the labelled CWE, which is the standard
  convention, but an upstream fix can be incomplete.
- **One CWE per entry.** Real code often contains more than one weakness. A
  finding we report that is real but not the labelled CWE is invisible here —
  it is neither credited nor penalised.
- **Selection is not random.** Entries are advisories that happen to carry a
  single-repository fix commit and a CWE. That is a biased sample of all
  vulnerabilities, and the bias is towards well-maintained projects that write
  good advisories.
- **Small n is reported as small n.** Rates from a handful of entries are noise;
  the runner labels them unreliable rather than printing a confident percentage.

- **A single entry can no longer end the run.** On 2026-08-19 a full run wedged
  at entry 186 of 315 on `GHSA-hcm8-x79p-wx2w` (apache/camel, a 649 MB tree —
  the largest in the population): the process stayed alive at 0.0% CPU with no
  progress for over six hours, so it had to be killed and 129 entries were never
  scored. Reproduced on a clean checkout, so this was a pre-existing property of
  the harness: `runScan` carries a deep-mode walltime budget and a per-file
  timeout, but nothing bounded a whole-entry scan, and a block that never
  resolves is not an overrun any of them observe. There is now a per-entry
  watchdog — `AGENTIC_SECURITY_BENCH_ENTRY_TIMEOUT_MS`, default 600 000 ms —
  and a timed-out entry is **UNSCORED**, by the same doctrine as an unfetchable
  one: excluded from every denominator, reported by name, never a miss.

  It bounds the awaited promise, not the work — JS cannot cancel an in-flight
  async operation — so a wedged scan keeps its handle and the run finishes via
  the runner's explicit `process.exit` rather than hanging. A completed
  measurement that names its casualties beats an indefinite hang that names
  nothing. Worth knowing when reading any figure published before this date:
  the harness that produced it could silently stall partway through.

- **Scope is the containing package, not the whole repository.** `pre/` and
  `post/` hold the largest ancestor directory of the changed files that fits a
  400-source-file cap — in practice the package containing the fix (median 185
  files). A vulnerability whose source sits in a DIFFERENT package is still
  unreachable, so recall remains a lower bound.

  The first version held only the changed files, and that was much worse:
  materialising the package raised recall from 12.5% to 32.5% with no detector
  change at all. Whole-repo would be better still and is not free — downloading
  is cheap, scanning is not, and at a useful population size it turns the
  benchmark into something nobody runs.

- **Precision is understated in the OPPOSITE direction.** With a package-wide
  scope, an unrelated instance of the same CWE elsewhere in the package counts
  as a false positive against this advisory's label. Some FPs are therefore
  real findings that simply are not this advisory's bug.

- **The sampling frame is narrow.** Entries are advisories carrying exactly one
  repository fix commit and a CWE — a biased frame favouring well-maintained
  projects. The population is 110 entries across three languages (Python 57,
  TypeScript 35, JavaScript 18). Report the CWE and repository distribution
  alongside any rate quoted from it.

- **Benchmark trees are purged before every scan.** The engine writes
  `.agentic-security/` into whatever it scans, and those files contain CWE
  identifiers. Audited on this population: 220 polluted trees, 544 state files
  carrying `CWE-` strings — so a second scan could read the first scan's
  conclusions as source. `runner.mjs` now purges before each scan AND refuses to
  score any finding whose path lies inside a state directory; the engine also
  skips `.agentic-security/` when walking. Three independent controls, because
  this was invisible for weeks. See the Non Mutating Scan PRD (removed post-implementation).

## Running it

```bash
npm run bench:independent:mine          # add entries from public advisories
npm run bench:independent:materialise   # rebuild pre/post WITH package context
npm run bench:independent               # score and print
npm run bench:independent -- --json
```

`bench:independent:fetch` is the older changed-files-only path. It is kept
because it is fast enough for a smoke test, but **it is not the measurement** —
it understates recall by roughly 2.6× and anything quoted must come from
`materialise`.

Budget roughly 8 minutes to materialise 40 entries; scoring the full 110-entry population took ~32 minutes on the maintainer machine. The
honest measurement is an order of magnitude slower than the dishonest one, which
is why the scope is capped rather than whole-repo.

Fetched source is cached under `bench/independent/cache/` and is **gitignored**:
this repository does not vendor other people's code. The manifest pins exact
commit SHAs, so a run is reproducible as long as upstream keeps its history.

## The `deep+discovery` configuration (opt-in; a local model, or a hosted one with consent)

`runner.mjs --deep --discovery [--discovery-model=<ollama model>] [--discovery-budget-min=10]` (and
`independent-baseline.mjs --run --discovery --discovery-model <model>`) adds the product's LLM candidate discovery, the engine
behind `hunt`, after the deterministic scan of every tree. Code lives in `discovery.mjs`; the rules it keeps:

- **No label steers the hunt, but the label chose the tree.** Each fetched tree is the largest directory around the files the
  fix changed that fits a file cap (`materialise.mjs`, `chooseScope`), in practice the package that holds the fix. A hunt
  over it is cheaper and narrower than the hunt a user would run over the whole repository, and callers in other packages are
  not in view. Within that tree: discovery is handed the tree and that tree's deterministic findings. File selection
  (`selectHuntFiles`, shared with the CLI), focus areas, lenses and the call and candidate ceilings are the product's
  defaults. The only setting is the per-tree wall clock, which is recorded.
- **Both sides are hunted.** A discovery finding in `post/` is a false positive like any other; hunting only `pre/` would
  credit recall and hide the precision cost. Findings are the union of both layers and the scorer is unchanged, so credit
  depends on the lens CWE (injection `CWE-74`, authorization `CWE-285`, cryptography `CWE-327`, others outside the
  `CWE_PARENT` table) reaching the label through the localized metric's hierarchy.
- **The model is local or nothing runs.** The product's `ollama` preset refuses a non-loopback host, and the preflight
  refuses an Ollama model served from a remote host (a "cloud" model answers on the loopback port and forwards the prompt).
  Start the server with `OLLAMA_NO_CLOUD=1` as a second guard, and with `OLLAMA_CONTEXT_LENGTH` large enough for the
  hunter prompt (up to 60 000 characters); the server default of 4096 tokens truncates it.
- **A hosted model needs consent on the command line.** Since 0.228.15 the runner accepts an endpoint that is not local only
  when the operator passes both `--discovery-endpoint=<url>` and `--discovery-consent=hosted`. Neither is read from the
  environment, and the run's identity records `modelEndpointMode: hosted-with-consent`. Source from the fetched trees is sent to
  that endpoint, which is why the flag exists.
- **The per-function strategy.** `--discovery-strategy=units` asks the model about one function at a time and records a
  verdict per function (`--discovery-max-calls` bounds one tree). Each side's summary carries `freshList`, the surviving
  candidates with file, line, weakness class and reason, so they can be judged later without paying for the run again.
- **An MLX server is a local model too.** `--discovery-provider=mlx` uses the product's `mlx` preset (an OpenAI-compatible chat
  server on loopback, such as `mlx_lm.server`; host from `AGENTIC_SECURITY_BENCH_DISCOVERY_HOST`, default
  `http://127.0.0.1:8080`). The preflight refuses a host that is not loopback and a model the server is not serving, and
  the run is recorded as `provider: mlx`, `modelEndpointMode: loopback`.
- **The deterministic half is unchanged.** The preset is set only while discovery runs, with every inherited model
  variable removed, so each deep scan runs exactly as in the `deep` configuration.
- **Incomplete is recorded, not hidden.** Each row carries a `discovery` block per side (calls, degraded and unparseable
  runs, refuted, `freshUnvetted` for findings whose panel cast no vote, budget exhaustion, hard stop), and the report's
  `discovery.totals` counts incomplete trees. An incomplete tree is scored with what discovery produced before it stopped.
- **It never mixes with a deterministic run.** The configuration is `deep+discovery`, chunk files are
  `RESULT-chunk-deep-discovery-*.json` (not matched by `merge-chunks.mjs`), the driver's run id hashes the model and budget,
  and its merge refuses a chunk whose configuration disagrees with the plan.

## The frozen protocol (QA-001 to QA-003), and what it does not do

`npm run evaluation -- <command>` (`scripts/evaluation.mjs`, modules in
`scanner/src/posture/evaluation/`) is the tooling for a *current-engine*,
*adjudicated*, *sealed* measurement. It is a separate instrument from the
population above: it never reads this directory's manifest or result file, and
the two populations are never merged into one figure.

What exists: a protocol that is frozen before any result is observed (pinned
versions, digests, licences, commits, scope, matching rules, budgets, thresholds,
grouped dev/sealed splits, a hash that makes any later edit detectable and a
refusal to amend it once a result is bound to it); label and negative schemas
with adjudication rules; a custodian store and leakage controls; and a runner
that records every outcome, scores timeouts and errors on known positives as
misses, and ablates the deterministic, deep-taint and model-assisted layers.

What does not exist: an independently adjudicated population or a sealed holdout.
No real human adjudication was performed to build this, so every real-code gate
(per-language F1 >= 0.80, >= 100 positives and negatives per core language, and
the rest) reports `insufficient-population` or `unmeasured`, never a pass.
`npm run evaluation:synthetic` exercises the whole path on three authored files,
labelled synthetic throughout; its numbers say nothing about engine accuracy.

## Supplementary sets (Haskell, extra Python), and what unseen entries score

Two manifests sit beside the population and never enter it, so its digest and split assignment are untouched:

- `manifest-haskell.json` (`mine-haskell.mjs`): the public Haskell advisory database, admitted by the same rule as the population (a weakness class assigned by the database, exactly one fix commit, a modified Haskell implementation file). 10 of 45 published advisories qualify; the file records why each other one was left out.
- `manifest-python.json` (`mine-supplement.mjs`): 60 further Python advisories, none of them in `manifest.json`, admitted by the population's own rule.

- `manifest-python-3.json` and `manifest-typescript-3.json` (`mine-supplement.mjs`): 60 more each, mined for round 24 and unread.
- `manifest-python-2.json` and `manifest-typescript-2.json` (`mine-supplement.mjs`): 60 more advisories each, mined after round 22. The miner skips every advisory already in any manifest beside it, so no set overlaps another. Nobody has read their entries; they are scored for counts only.

Fetch and score either with `--manifest=<file name>` on `materialise-cli.mjs` and `runner.mjs`. A supplementary run has no split assignment.

Measured 2026-12-09, engine 0.228.10, deep configuration, localized scoring, on entries nobody had read when they were scored:

| Set | Detected | Detected anywhere in the project (diagnostic) |
|---|---|---|
| Haskell advisories | 0 of 10 (too few for a rate) | 1 of 10 |
| Extra Python advisories | 2 of 60 (3.3%) | 15 of 60 |
| Development-split entries outside the measured population, second sample of 70 (1 unscored) | 4 of 69 (5.8%) | 16 of 69 |
| Development-split TypeScript and Python entries outside the population (1 unscored) | TypeScript 7 of 95 (7.4%), Python 2 of 10 | 31 of 105 |

Read with the population's own figures: entries studied while designing detections score far higher than these, so these are the closer estimate for code the engine has not seen. The first sample of 70 was read to design three detections after it scored 4 of 70; it scores 6 of 70 now and is development data from then on. The same applies to any set above the moment its misses are studied.

### Round 23 (engine 0.228.11): the same sets before and after

Round 23 added seven data-flow mechanisms and one detection, designed from 48 studied misses (cross-site scripting, request forgery and path classes). Scored on 2026-12-09 with the released 0.228.10 engine and with the round's engine on the same fetched trees:

| Set | 0.228.10 | 0.228.11 | Status of the set |
|---|---|---|---|
| Second extra Python set (1 unscored) | 3 of 59 | 3 of 59 | unseen |
| Second extra TypeScript set | 7 of 60 | 7 of 60 | unseen |
| First extra Python set | 2 of 60 | 3 of 60 | studied for this round |
| The 34 studied misses inside the population's splits | 0 of 34 | 1 of 34 | studied for this round |

The round did not move either unseen set. Most of the studied misses are defects inside a library's own escaping or validation code, with no request source and no sink for a data flow to connect, so flow mechanisms do not reach them. Total findings on the 119 unseen projects rose by 20 across both sets between the two runs.

Problems in the advisory data found while reading the studied entries, recorded here and not corrected in the frozen manifests: the `files` list keeps the first five changed files in alphabetical order and so omits the file that carries the fix in at least four entries (localized scoring cannot credit a detection there); four pairs of entries are one fix listed under two advisory ids; one fix is in C code of a Ruby package; one is a version bump of a hosted script URL.



### Round 24 (engine 0.228.12): a third unseen sample, and the second samples after being studied

`manifest-python-3.json` and `manifest-typescript-3.json` (`mine-supplement.mjs`, 60 advisories each, mined 2026-12-10) are new and nobody has read their entries. The second samples and the Haskell set were read to design this round's rules and are development data from here on. Scored on 2026-12-10 with the released 0.228.11 engine and with the round's engine on the same fetched trees:

| Set | 0.228.11 | 0.228.12 | Status of the set |
|---|---|---|---|
| Third extra Python set | 0 of 60 | 0 of 60 | unseen |
| Third extra TypeScript set (2 unscored) | 2 of 58 | 2 of 58 | unseen |
| Second extra Python set (1 unscored) | 3 of 59 | 8 of 59 | studied for this round |
| Second extra TypeScript set | 7 of 60 | 12 of 60 | studied for this round |
| Haskell advisories | 0 of 10 | 1 of 10 | studied for this round |

No entry of either unseen set changed verdict. Total finding counts per tree are not comparable between these runs: three scans ran at a time and the same project swung both ways between the two engines, which is the scan's time budget and not the change.

### Rounds 25 to 27 (engines 0.228.13 to 0.228.18): the per-function hunt with a hosted model

The rounds above measure the rule engine. These measure the `deep+discovery` configuration with `--discovery-strategy=units`
and a hosted model (Claude Opus 5.5, medium effort, used with the operator's consent), on the vulnerable and the fixed tree of
each advisory. The advisories were chosen by tree size only, smallest first, because each function is one model call, and a
tree here is the package around the fix, not the repository (the `deep+discovery` section above). The 20 unseen advisories
come from 15 repositories: one project appears three times and three appear twice, so the trees overlap. Each tree was hunted
once, and the seven that were run a second time gave different candidate counts on six of fourteen sides (the second run also carried a fix to how replies are read, so not all of that is run-to-run variation). Measured
2026-12-11 to 2026-12-13, localized scoring. The verdicts below were re-read from the recorded results on 2026-12-13.

| Advisories | Rule engine alone | With the hunt | False alarms scored on the fixed trees |
|---|---|---|---|
| 17 from the third Python and TypeScript sets (unseen), 27 to 264 functions on the vulnerable tree | 1 of 17 | 4 of 17 | 0 |
| 3 more from the third TypeScript set (unseen), 292 to 327 functions on the vulnerable tree | 0 of 3 | 0 of 3 | 0 |
| All 20 unseen advisories | 1 of 20 | 4 of 20 | 0 |
| 2 Haskell advisories (studied in round 24), 147 and 184 functions | 1 of 2 | 1 of 2 | 0 |

With a 9 GB model on the same machine the hunt added nothing on the first ten of the seventeen (1 of 10 with and without it,
1,658 calls, 5.7 hours).

What the table does and does not show:

- **The three added detections come from the hunt alone**, each reported on the vulnerable tree and not on the fixed one.
- **The second sample gave nothing.** On the three larger trees every one of the 935 functions on the vulnerable side got a
  verdict and no candidate was reported on either side. 27 of those functions were longer than one prompt shows and were read in
  part; releases before 0.228.19 counted them as examined clean. Two of the three advisories are in one project. So 4 of 17 was not a rate, and 4 of 20 is not one either: twenty advisories, chosen for
  size. The three missed here are a file-exposure weakness and two resource-exhaustion weaknesses. Their misses were not read,
  because the set stays unseen.
- **The Haskell row is not an unseen result and the hunt added nothing to it.** The one detection is credited to a rule written
  in round 24 after that set was read. The hunt reported the same line on the vulnerable tree and not on the fixed tree, so it
  agrees with the rule and adds no detection. Releases 0.228.17 and 0.228.18 described this as one of two found by the hunt
  against none for the rules, and gave a total of 5 of 22 against 1 of 22. The correct totals are 5 of 22 against 2 of 22, and
  the comparison that means something is the unseen one, 4 of 20 against 1 of 20. On the second Haskell advisory the hunt
  reported the unchecked path on both trees and scored as missed; its claim that the fix is incomplete was not verified.
- **Two fixed-tree runs of the second sample stopped at the spending cap** with 70 and 69 functions unexamined. The ledger
  reported them as having no verdict.

**What the hunt reported away from the advisory's lines.** Seven of the seventeen were run again to record every surviving
candidate, and one reader judged each against the code in its tree:

| | Vulnerable trees | Fixed trees | All |
|---|---|---|---|
| Candidates | 53 | 26 | 79 |
| Real: the weakness is in the code as shipped | 35 | 7 | 42 |
| Correct reading, harm depends on the calling application | 16 | 15 | 31 |
| Wrong | 2 | 4 | 6 |

The 79 are about 30 distinct defects by hand count (41 groups by the product's own grouping). All 6 wrong ones cite a function
whose input is checked by a caller or cleaned by a helper outside the text the model was shown. This is one reader on seven
repositories: a first precision reading, not a gate and not a rate.

**The refutation panel, shown the callers.** Re-run on those 79 after the panel was given the call sites and the body of the
check a caller runs before the call:

| | Before | Call sites only | With the body of the caller's check |
|---|---|---|---|
| Wrong survivors refuted (of 6) | 0 | 1 | 6 |
| Other survivors refuted (of 73) | 0 | 1 | 1 |

These are the same candidates that prompted the change, so the figures show the mechanism does what it was built for and say
little about new code.

**Fix proposals (`hunt --propose-fixes`).** One function rewritten per finding and kept only if it passes the scope, parse and
signature checks and two model checks. Nothing was applied, compiled or run against a test suite.

| Outcome | 53 Python and TypeScript survivors | 24 Haskell survivors |
|---|---|---|
| Passed every check | 24 | 10 |
| The model said the fix belongs in another function | 12 | 5 |
| Failed a check | 13 | 9 |
| Not attempted, or reply not parseable | 4 | 0 |

Of the 24 that passed in the first column, 16 rewrite a function the maintainers also changed, and 6 were read in full and are
correct. Of the 10 in the second, 3 were read and are correct, and none was compiled. This is not a held-out fixer measurement:
the trees are the ones the findings came from.

**Records.** The verdicts and counts of every run above are in `hunt-evidence/2026-12/index.json`, one row per advisory and
run, with the layer that earned each detection. The titles, reasons and locations of the candidates are not in this repository:
they describe possible weaknesses in other people's projects, some on trees whose fix does not address them. Each is reduced
to its class and a digest of the full record, which the operator keeps. Since 0.228.19 the runner prints the split itself
(`detections by layer`, with the count added by the hunt) and records `detectedBy` per entry.

**Cost.** About a cent per function examined on the first sample and about 1.5 cents on the second.
The whole programme made 10,307 model calls, metered at 118.30 US dollars on a ledger that prices above list.

### Review item 9 (engine 0.228.34): the sealed split, scored once

The grouped sealed split (`splits.json`, 20% of the 423 repository groups) had never been scored. On 2026-12-16 its Python and
TypeScript entries were scored once, by a run declared final and recorded in the local sealed-access ledger, with the
deterministic deep configuration, localized scoring and no model in the scan. Haskell is not covered: the population has no
Haskell entries. The other languages of the split were not scored. Evidence: [sealed-0.228.34.json](sealed-0.228.34.json).

| Scope | Entries | Detected (TP) | Missed (FN) | False alarms on fixed trees (FP) | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| Python | 35 | 1 | 34 | 1 | 1 of 2 | 2.9% | 0.054 |
| TypeScript | 66 | 1 | 65 | 6 | 1 of 7 | 1.5% | 0.027 |
| Both | 101 (34 repository groups, 0 unscored) | 2 | 99 | 7 | 22.2% | 2.0% | 0.036 |

95% intervals on the pooled figures: precision 6.3% to 54.7% and recall 0.5% to 6.9% (Wilson), F1 0 to 0.081 (grouped
bootstrap over the 34 groups, 2,000 replicates). A finding of the advisory's weakness class anywhere in the project, a
diagnostic only, appears on 35 of 101 vulnerable trees and on 36 of 101 fixed trees, so it does not tell the two apart.

This agrees with the unseen samples above (0 to 7% recall) and not with figures on studied entries. It is the closest
estimate this repository has of how the rule engine does on Python and TypeScript code it was not tuned on. It is not an
adjudicated population, and two detections give no reliable per-language rate.

**Fixes.** Of the 2 detections, the fixed tree removes the finding from the fixed lines for 1. The deterministic fix
synthesiser produced a fix for neither (0 of 2). Upstream fixed the SQL injection with an identifier-quoting helper and
the resource-exhaustion defect with a range check, and neither is a shape the synthesiser rewrites.

**A local model as validator (local Qwen, 9B, 4-bit; not comparable with any hosted-model figure).** The 10 findings the
scan reported (the 2 detections and the 8 false alarms on fixed trees) were sent to the validator through the `mlx` preset.
All 10 came back "reject". A follow-up on 4 of them, plus one authored control with plainly string-built SQL, recorded the
model's reasons:

| Case | Truth | Verdict | What the model said |
|---|---|---|---|
| Authored control | real | accept, 0.95 | correct: input concatenated into the query |
| SQL injection (CWE-89) | real | reject, 0.95 | the double-quote wrapping sanitises the names; it does not escape a quote inside a name, which is the defect |
| Resource exhaustion (CWE-400) | real | reject, 0.95 | a lower-bound guard prevents unbounded growth; the missing upper bound is the defect |
| False alarm on a fixed tree | not real | reject, 0.95 | correct |
| False alarm on a fixed tree | not real | escalate | the reply failed the validator's integrity check; it had said reject in the first pass |

The model accepts an obvious case and is misled by code that looks like protection, citing the defective lines as the fix
with high confidence. A reject only moves a finding to needs-review and never deletes it, so nothing was lost here, but this
model is not usable to filter findings. Five cases give no rate.

**Status of the split from here.** The scored Python and TypeScript entries are spent as a held-out measure for these engines.
Their misses are not read, so that a later engine can be scored on them once more and reported as a second look, never as
unseen.

