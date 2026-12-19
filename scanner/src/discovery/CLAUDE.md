# scanner/src/discovery/

LLM-driven candidate discovery, gated by the deterministic engine.

User entry point: `agentic-security hunt --root <dir>` (`cmdHunt` in `bin/agentic-security.js`),
documented in `commands/scan.md`. Advisory only — it never gates a build and its
output does not enter `last-scan.json`.

`partition.js` splits the call graph into disjoint focus areas · `lenses.js`
holds the seven hunting lenses and the prompt builder · `hunter.js` runs one
bounded (area × lens) pass · `confirm.js` routes each candidate back through
the taint engine · `disprove.js` runs the three-angle majority-vote refutation
panel · `judge.js` shapes findings and dedupes against the prior scan ·
`llm-invoke.js` is the single injected LLM endpoint caller shared by
`hunter.js` and `disprove.js` (no other module may talk to an LLM directly) ·
`index.js` composes them.

## Detector-spec synthesis (`detector-spec-synthesis.js`, 0.195.22)

The `detector-spec-synthesis` capability (Labs): a detector-spec PROPOSAL drafted by a model from sample vulnerable files, for a human to review and never incorporated automatically. `scripts/synthesize-detector.mjs` is a thin front over `synthesizeDetectorSpec`. Order: the assurance feature gate (`detector-spec-synthesis`, off by default), then `evaluateEgress` BEFORE any sample is read (a denied call reads nothing), bounded reads (`SYNTHESIS_LIMITS`), a CSPRNG nonce, `guardedModelCall` (redaction, request cap, deadline, audit, output cap), `parseLastJsonObject` from the validator, then `validateDetectorSpec`, closed-world: identifiers only, never patterns, unknown fields refused, the nonce echoed; raw model text is never returned. `proposalOutputPath` confines the written proposal to the working directory and never under `scanner/src`. Pins: `test/discovery-spec-synthesis.test.js` (in `test:discovery`) and the synthesis cases of `test/egress-policy.test.js`.

## Rules

- **A hunter proposes; it never decides.** `confirm.js` sets a confirmation
  tier and never filters — an `unconfirmed` candidate still proceeds, because
  the taint engine models only a subset of the program and the absence of
  corroboration must never be laundered into a false-positive verdict.
  `disprove.js` is the only stage that removes a candidate: nothing reaches a
  report without surviving refutation there.
- **Every LLM call is an injected `llmInvoke`.** No module may import an SDK or
  hard-code an endpoint. Absence of an LLM degrades to an empty, well-formed
  result — it never throws and never blocks a scan.
- **Silence never refutes.** A probe that says nothing lowers a candidate to
  `unconfirmed`; only an argued majority refutes. A voter that errors is
  excluded from the denominator, not counted as agreement.
- **Severity comes from evidence, not from the model.** The confirmation tier
  sets it: taint-confirmed → high, sink-adjacent → medium, unconfirmed → low.
  This layer never emits `critical`.
- **Ids are content digests.** No clock, no randomness, anywhere in an id, a
  digest, or a sort key.
- **Bounded by default.** The pipeline is multiplicative — areas × lenses
  hunter calls, then three refutation votes per surviving candidate. Six
  files produced 168 LLM calls before C3. `makeBudget` in `index.js` wraps
  `llmInvoke` so every call is counted against a ceiling, and `maxCandidates`
  caps what reaches the panel. Never remove a bound without replacing it:
  an unbounded run's cost is a function of repository size.
- **An exhausted budget means INCOMPLETE, not clean.** Exhaustion arrives
  through the same degradation path as a dead endpoint and lands in
  `coverage.reasons`. A capped candidate is neither a finding nor cleared —
  it was not examined, and the report says so.
- **Coverage is reported.** Degraded runs and their reasons appear in every
  report. A half-failed pass must never read as a clean one.

## File selection and the budget seam

`selectHuntFiles(scanRoot)` in `index.js` is the one definition of what `hunt` reads (languages, ignored directories, the
2000-file cap); `cmdHunt` and the independent bench's `deep+discovery` configuration (`bench/independent/discovery.mjs`) both
call it, so a measurement cannot select differently from the CLI. `makeBudget` now bounds a model callback resolved from
configuration too: with no injected `llmInvoke`, `runDiscovery` passes `wrapInvoke` to `hunter.js` and `disprove.js`, which
apply it to what they resolve. Before, only an injected callback was counted, so `hunt` driven by configuration had no call or
wall-clock ceiling.

## When taint evidence overrules the panel (confirmation tiers)

`makeTaintProbe` sets `taint-confirmed` only when a taint finding in the same file, within two lines of the cited line, is the
same class of weakness the candidate claims (`confirm.js` `taintCorroborates`: injection, access control or cryptography,
grouped by CWE; a lens CWE and the taint finding's CWE must fall in the same class). A nearby flow of another class, or any
flow next to a claim no flow can establish (business logic CWE-840, feature abuse CWE-799, chained CWE-1173, wildcard
CWE-710), is `sink-adjacent`. Mechanical precedence (`disprove.js`: a refuting majority does not remove a `taint-confirmed`
candidate, it marks the refutation `overridden`) therefore applies only to a candidate the taint finding actually corroborates.
Why: a panel voted 3-0 against a wildcard "Potential Vulnerability in Anthropic API" candidate and it survived as confirmed with
high severity because a SQL-injection flow sat on the same line. The two-line window is kept because a hunter cites the start
of a statement whose sink may be a line or two below. Pinned in `test/discovery-corroboration.test.js`.

## Unvetted survivors

Silence never refutes (above), so a candidate whose panel cast no vote (a spent budget, a dead model) still reaches `fresh`. It
is marked: `judge.js` sets `unvetted: true` and `confidenceTier: 'very-low'` on any finding whose panel ran and was
`undecided`, after the stable id is computed (so the id does not change), and `hunt` prints `UNVETTED` beside it. A candidate
that never went to a panel (context intelligence's deterministic findings) has no missing verdict and is not marked. Severity
stays evidence-derived. The coverage block already says when the panel returned no votes at all.

## Nix partitioning

`partition.js` `partitionNixFiles` groups `.nix` files by their import structure (a configuration and the modules it imports are
one area), merged areas are capped, and hunter prompts for Haskell and Nix are redacted (split literals joined first) before they
leave the process. `hunt` includes `.hs`, `.lhs` and `.nix`. With no endpoint every run is degraded and says so.

## Invariant proposals (X-402)

`lenses.js` `invariantProposalFor(candidate)` maps a candidate from a state-oriented lens (`authz`, `business-logic`, and
`feature-abuse` when it is about tenants) to a PROPOSED invariant skeleton (`posture/invariants/lifecycle.js`): authored by the
model, with the candidate as source evidence and a high uncertainty. `runDiscovery` reports them as `invariantProposals` only when
`opts.invariantProposals = { config }` is passed AND the `invariant-scenarios` feature is enabled in that config; nothing else in the
report changes. A proposal is a hypothesis: it can be run as a scenario and its violations are reported as candidates, but only a
human reviewer's signed approval in the invariant ledger makes it a requirement, so a hunter never establishes its own ground truth.

## Advisory/gating separation (X-207)

Hunt output stays advisory in code, not just by convention. `memory.js` writes only through
`posture/verification/advisory-state.js` (`writeAdvisoryState`: one allowlisted file, atomic rename, never through a link), and
`report/index.js` excludes every hunt hypothesis from findings and exit codes. A hypothesis crosses into a finding only through
`promoteHypothesis` (`posture/verification/hypothesis-promotion.js`), reached from `runDiscovery` only with
`opts.promote = { policy, verify }`: a verifier receipt the promotion code verifies, an explicit policy, and an audit record. The
panel's votes, a confidence score and the confirmation tier are never inputs to that decision.

## Localization and classification of candidates (round 11)

`lenses.js` `buildHunterPromptWithMap` shows each file with its original line numbers (`  12| code`) and shares the character budget across the area's files by water-filling (`allotBudget`), so one large file can no longer spend the whole prompt; a file is cut at a line boundary and the prompt says which lines were shown. It returns `shown[file]` (range, truncation, the redacted line text, `lineMapped`: false when redaction changed the line count, in which case the file is shown unnumbered). `hunter.js` checks every citation against that map: a line outside the shown range (`line-not-shown`) or a file the prompt did not show (`file-not-shown`) is discarded; a `code` anchor must match the cited line's shown text (whitespace collapsed), may move the citation to the one matching line within two (recorded as `citedLine`), and is discarded when it matches none (`anchor-mismatch`) or several but not the cited one (`anchor-ambiguous`). A candidate without an anchor is kept and marked `anchored: false`. Counts are in the hunter result's `citation` block and the transcript. `classification.js` decides the CWE: the model may propose one; it is kept only when the lens can raise it (`LENS_CWES`; wildcard and chained may raise any listed one) and, for a weakness that is an operation on a value, the cited line or the two after it hold that operation (`OPERATION_EVIDENCE`): `cweBasis: 'operation-checked'`. Authorization and logic weaknesses have no syntactic operation and are kept as `model-proposed`. Anything else keeps the lens CWE (`cweBasis: 'lens'`, with `proposedCwe` and `cweRejected` when a proposal was refused). One CWE is recorded, never a list. Corroboration (`confirm.js`) is unchanged and now sees the specific CWE. Not measured end to end: no discovery run was made in this round (the local-model budget problem in the lessons document is unchanged). Tests: `test/discovery-citation.test.js`.

## Contract-aware mode and the evidence-grounded panel (contract-driven verification, 0.222.0)

`runDiscovery(ctx, { contractMode: { contract, approval, supplier? } })` is additive and off by default. With it, `context-supplier.js`
reads the context-intelligence store of `scanRoot` (a verified, hash-bound bundle per entry point) and: the hunter prompt gains a
VERIFIED CONTEXT block (the contract's invariant statements and the area's context packages, fenced as data, within a third of the
budget) and asks for `invariantId`, `attacker` and `prerequisites` as hypotheses; every candidate gets `candidate.qualification`
(`contracts/qualification.js`); the panel's challengers see the exact span and the recorded controls, and vote a cited blocker
(`refutation-vote/2`, `disprove.js` header). A blocker disqualifies only when its citations resolve against the bundle AND a
deterministic mechanism supports the control kind it names (the context layer's protection verdict on a reaching entry point, or the
taint layer's clean-site record); a model-only majority leaves the candidate `contested`, with the objections kept; a vote without
evidence (including every legacy Boolean vote under a supplier) never removes. The report gains `contract`, `candidatesAll` (every
candidate with its `history[]` of stage decisions) and `attrition`. Memory remembers a refutation only when it was grounded. Without
`contractMode` nothing above runs and the legacy panel behaves exactly as before.

Two defects fixed on the way: `coverage.citationsDiscarded` was always 0 (the per-run entries never carried the hunter's count), and
`--no-memory` cleared `scanRoot`, which also names the project whose egress policy and redaction apply; `opts.memory === false` now
turns memory off on its own.

## File read (`file-read.js`; `hunt --strategy files`)

One small prompt per file. `rankReadFiles` orders the project's source files by the surface score of their own text (tests,
examples, generated and vendored files and type declarations are left out) and `runFileRead` reads the first `maxFiles` (40 by
default). The reader is shown the numbered file between markers that carry a tag derived from the text, with the questions
`checklists.js` chose for the file's families, and replies `{risk, spots:[{line, cwe, confidence, why}]}`: where a fix would land.
Each spot becomes a candidate, filed under the lens that owns its CWE (`lensKeyForCwe`), with the class kept only when the cited
lines hold that operation (`classifyCandidate`); a line the reader was not shown is discarded and counted. Candidates are ordered
by the reader's confidence, then the file's risk, so the candidate cap keeps the likeliest. Confirm, the panel and the judge are
shared with the other strategies: a spot is a place to look, never a finding.

- **Why it exists.** Measured on the same 50 development entries with a small model: an exploring session with tools found the
  labelled defect in 5, the per-function hunt in 2, the file read in 7 at a small fraction of the cost. Figures for this module
  itself are in the changelog entry that introduced it.
- **Readings are carried (0.228.41).** A reading is stored in the hunt memory under a digest of the whole prompt (file text,
  questions, wording), so a second run reads only what changed and `fileLedger.carried` says how many were reused; a file that
  addresses the reviewer and drew no spot is never stored. `memory.js` signs the stored readings with the per-install key and
  drops them when the signature does not verify, because a repository can ship a memory file of its own. `--no-memory` reads
  everything again. The unit verdicts in the same file are older and are not signed.
- **A long file can be shown in part (0.228.42, `focusRanges`; off by default).** With `focusChars: N` (`hunt --focus-chars N`)
  and the call graph, a file over N characters is shown as its first lines (up to 40, before its first function) and whole functions in the
  surface map's order until the cap, each gap marked with the line range left out; lines keep their own numbers and
  `shown[file].ranges` is what a citation is checked against. Such a file counts as read in part. Measured at 30,000: 80% of the
  characters, the changed lines still in view for 234 development entries against 240, but the small reader found 5 of 50 against 7
  of 50 for whole files (changed lines flagged in 16 against 20). That is why it is an option and not the default; do not turn
  it on by default without a run that shows no loss.
- **Coverage.** `coverage.fileLedger` carries `ranked`, `planned`, `read`, `failed`, `notRead`, `carried`, `stoppedBy`. A file that was not
  read, a failed call and a reply with no risk figure are gaps in `reasons`, never a clean result. A file that holds text
  addressed to a reviewer and drew no spot is named as suspect.
- **It cannot be scoped to a change** (`--changed-since` selects the unit strategy: a scope is a set of functions).

Tests: `test/discovery-file-read.test.js` (in `test:discovery`). Bench: `bench/hunter-pilot/run.mjs --focus=spots --reader=files`.

## Coverage-driven hunt (`units.js`, `unit-hunt.js`; `hunt --strategy units`)

The area hunt answers "is there a finding somewhere in this area" and records nothing about which functions the model never saw
(a file past the prompt budget is cut, areas past `maxAreas` merge into `misc`). `runDiscovery(ctx, { strategy: 'units' })` replaces
the area and lens loop for that run with one model call per **unit**: a function (from its first line to the line before the next
function of the file; a file with no function is one unit) shown with its own numbered lines, the first lines of the project
functions it calls, the lines that call it, and the engine facts inside it. Only the unit's own lines can be cited
(`shown[file]` carries the unit's range, so `hunter.js` refuses a citation into the context blocks). The model names a lens per
candidate; an unknown name falls to the wildcard lens and `classification.js` decides the CWE as before. Confirm, the candidate
cap, the panel and the judge are shared with the area hunt, and the default strategy is unchanged.

- **The ledger is the stopping rule.** `makeLedger` holds one state per unit (`not-examined`, `clean`, `flagged`, `failed`).
  `coverage.unitLedger` reports the counts, `complete` (no unit without a verdict), what stopped the run and the next units. A call
  that throws, a reply that is not JSON and a spent budget leave a blind spot, never a clean verdict. Hunting stops at 60% of the
  call budget (`huntShare`) so the panel has calls left.
- **A verdict is conditional on the view.** A unit id is a digest of the unit's text and the text of the functions it calls.
  `memory.js` keeps `units: { id: { state } }`; a later run carries a verdict only for an unchanged id, so an edit to the function or
  to a callee makes it unexamined again, and a second run continues from the blind spots.
- **Engine facts are conditions.** `factsFromSuppressions` reads the scan's suppression ledger (`ctx.suppressions`, or
  `priorScan.suppressions`) and keeps the entries the engine decided by recognising a guard or a sanitizer (never a human's ignore
  pragma). The prompt states each as "the engine saw X at line N and did not report it because it recognised a guard; that holds only
  if the guard covers every path and every form of the value", and `rankUnits` examines such units first. Ranking reads the code and
  the engine's own output only.
- **Reading order is the surface map (`surface.js`).** `rankSurface` scores each unit from its own text: ten families of
  operation where a mistake becomes a security defect (outside input, access decisions, paths, URLs, running or loading code,
  parsing and escaping, object merging, cryptography, queries, bounds), breadth before volume, plus a share of its file's score, a
  little for parameters and callers, and engine facts. On the development split the defect's function is in the first 40 units for
  55% of entries (47% for the earlier structural order `rankUnits`, 26% reading file by file), and within 4,000 lines of reading for
  67% (54% file by file). Weight changes around these values did not move it. `opts.order: 'structural'` keeps the earlier order.
  Measure with `bench/hunter-pilot/unit-rank.mjs` (no model).
- **Each unit is asked about what it does (`checklists.js`).** `concernsFor(families)` turns the unit's strongest families into a
  few questions, each naming the property at stake, and `buildUnitPrompt` puts them before the source as our own text
  (`ctx.concerns`: single lines up to 400 characters, at most 12). `opts.concerns: false` asks none. No family pattern and no
  question may name a package, an advisory or a benchmark entry (`test/discovery-surface.test.js` checks both manifests).
- **Variants of the project's own past fixes are read first (`variants.js`).** `shapesFromHistory(scanRoot)` reads `git log` for
  subjects that name a security concern and an act of fixing, and from each such commit's diff takes the calls that were already
  there (sinks) and what the fix introduced (guard calls and short literals on added lines only; tests, documentation and comment
  lines left out). `findVariants` returns the units that make a sink call and hold none of the guards; a sink a tenth of the units
  call is skipped and a shape matching more than 25 units is dropped. Those units go to the front and are asked about the fix. Only
  the short hash and identifiers that match a strict pattern reach a prompt, never a commit subject. A tree that is not the root of
  a repository has no history of its own and gets none (so a fixture inside this repository is not handed this repository's fixes).
  `opts.variants: false` turns it off; `opts.history = { shapes }` supplies shapes. A variant is a lead, never a finding.
- **Reply parsing.** `extractJsonWithFlag` takes the first balanced object when the whole span does not parse: a small local model
  often writes one closing brace too many, which had made every such reply a degraded run in both strategies.
  When that fails too, the answer is the last fenced block, otherwise the first later brace that opens a whole object with at
  least one key: a capable model explains itself first and quotes code in the explanation (`the dict {'bar': None}`), so the
  reply's first brace was not the object's and a valid "nothing to report" became a blind spot (45 of 4,561 calls in one hosted
  run). An empty `{}` in prose is not an answer, and an unfinished object is closed only from the reply's first brace.

Tests: `test/discovery-units.test.js`, `test/discovery-surface.test.js`, `test/discovery-variants.test.js` (in `test:discovery`). Bench: `--discovery --discovery-strategy=units` in
`bench/independent/runner.mjs`, which also hands the deterministic scan's suppression ledger to discovery. The bench refuses any
model endpoint that is not a local one unless the operator passes both `--discovery-endpoint=<url>` and
`--discovery-consent=hosted` on the command line (neither is read from the environment); the run's identity then records
`modelEndpointMode: 'hosted-with-consent'` and the report line says so. The endpoint takes `{prompt}` and returns `{text}`.
Each side's summary keeps what survived as `freshList` (file, line, class, title, the reason cut to 600 characters, tier; at most
60), because a run that records only counts has to be paid for again before anyone can judge its output.

**What the survivors are worth (read by hand, 0.228.16).** 79 candidates from seven unseen advisories (53 on vulnerable trees, 26
on fixed ones), each read against the code: 42 real, 31 a correct reading of the code whose harm depends on how an application
uses the library, 6 wrong. All 6 wrong ones cite a function whose input is checked in its caller or cleaned in a helper the
per-function view did not show. The 79 are about 30 distinct defects: one unquoted command string reported once per function that
builds one, and a file-reading filter reported once for the filter and once for the helper it calls. So the two open problems are
repeats of one root cause and checks that live outside the function, not invented code. One person's reading of a small sample.

**Detection so far, hosted model (re-read from the recorded results, 2026-12-13).** On 20 unseen Python and TypeScript
advisories chosen for small trees: 4 of 20 with the hunt, 1 of 20 for the rules alone; the three largest trees gave no candidate
on either side. On 2 Haskell advisories: 1 of 2 either way. That detection carries `matchedParser: HS-RULES`, a rule written in
round 24 after the Haskell set was read; the hunt reported the same line, so it adds nothing there and the set is not unseen.
Releases 0.228.17 and 0.228.18 credited it to the hunt (5 of 22 against 1 of 22); the right totals are 5 against 2 of 22. Before
crediting a detection to the hunt, read `matchedParser` in the per-entry result and score the same entry without `--discovery`.
The tables are in `bench/independent/README.md` (rounds 25 to 27).

## Root causes, change scope, call context and fix proposals (0.228.17)

Four additions to the per-function hunt. Each is in its own module with the reason at the top; this is the map.

- **`root-cause.js` (`groupRootCauses`).** Groups the surviving findings without removing any: two findings in one file whose cited
  lines call the same function and whose weakness is of one family (`same-operation:<name>`), or a finding whose cited lines call
  the function another finding is inside (`helper:<name>`). Calls are read from the cited lines only, inside the cited function,
  and a function's own heading is not a call (two short neighbours otherwise read each other's heading). The report gains
  `rootCauses`; the findings themselves are not changed (a promotion audit record hashes its hypothesis). A group is keyed by candidate id, because two reports of one operation in one
  file can share a stable id. On the 79 survivors read by hand it gives 41 groups (the hand count was about 30). In Haskell a
  call is application without parentheses, so there a name counts when it is a project function or is written with a module
  qualifier, never a bare local name (0.228.18); the helper rule also needs the two reports to be of one kind (same CWE, or both
  injection or path), because a chain of helpers holds more than one defect. The 43 recorded Haskell survivors give 33 groups.
- **`change-scope.js` (`hunt --changed-since <ref>`).** `changedLinesSince` reads the lines changed since the merge base with the
  reference (committed, staged, unstaged, untracked) through hardened git, and `scopeUnits` keeps the functions with an edited
  line and the ones that call an edited function. `runUnitHunt` builds its ledger from that scope alone and reports
  `unitLedger.scope`; a reason line says how many functions were not looked at. A reference that could be read as an option or
  cannot be resolved stops the run (exit 2): no silent fall-back to everything or to nothing.
- **`call-context.js` (`makeCallContext`).** Outside contract mode the panel is shown, beside the cited source: up to four places
  that call the cited function with the lines before the call, the bodies of project functions a caller runs before the call (and
  one function such a check hands on to), two call sites one level up, and the bodies of functions the cited lines call. Call
  sites come from the call graph, else from a name search; a common name (`delete`, `add`) is searched only as a method of its
  class (`storage.delete(` for `Storage.delete`), test files are left out when product code calls the function, and a closure
  belongs to the named function it is written in. The prompt says a check at only some call sites refutes nothing, that a
  partial list cannot prove every caller checks, and that a public function is reachable without its callers.
  `runDiscovery` passes it by default (`callContext: false` turns it off). Measured on the 79 hand-read survivors, panel only:
  6 of the 6 wrong ones are now refuted (0 before), and 1 of the 73 others (an argument-injection claim read as conditional).
  The first version showed call sites without the body of the caller's check and refuted 1 of 6: voters declined to rely on a
  validator they could not read, which was the right answer to an incomplete view.
- **`fix-proposal.js` (`proposeFix`; `hunt --propose-fixes`).** The model rewrites the one function that holds a finding, and
  the rewrite is kept only if it passes, in order: `shown-as-is` (redaction changed nothing in the function), `scope` (only the
  function's lines and whole added import lines, bounded size), `changed` (code, not comments), `parses` (every function of the
  file is still there), `signature` (same parameters), `re-examined` (MODEL: the rewritten function through the hunt's own
  prompt draws no candidate of the same family) and `closure` (MODEL: a challenger told to find how the weakness survives, or
  what the rewrite breaks, finds neither; silence fails). `functionExtent` reads where a function ends from its layout, because
  a unit ends at the next function's first line (which cuts an outer function at its first callback). A proposal is printed,
  never applied, and `passed-checks` carries `notEstablished` (tests not run; two checks are a model's reading). The model may
  answer `not-fixable-here` with a reason. Measured on the 53 hand-read survivors of seven vulnerable trees: 24 passed, 12
  not fixable here (all in the template library whose file-reading filters are its documented purpose), 13 failed a check
  (11 closure, 2 re-examined), 3 not attempted (a callback in no named function), 1 unparseable reply. Of the 24 that passed, 16
  are in a function the maintainers also changed in their fix. Six were read in full and were correct; the other 18 were not read.

Since 0.228.18 a finding inside a callback that no named function holds (a handler passed to a registration call at the top of a
file) is rewritten as its whole top-level statement, whose first line must be kept, and `hunt --propose-fixes --run-tests` adds a
`tests` check through `fix/test-commands.js` `runTestsOnPatchedCopy`: a newly failing test fails the proposal, and a suite that
cannot run leaves `notEstablished` saying so.

Tests: `test/discovery-root-cause-scope.test.js`, `test/discovery-call-context-fix.test.js` (both in `test:discovery`).

## The panel sees the cited source (`disprove.js` `sourceSpanFor`)

Outside contract mode a voter used to receive the hunter's title and rationale and a `file:line`, with the instruction to weigh the
claim against the evidence at that location, and no code. A vote was then a judgement of one sentence, and a majority of such votes
removed the candidate. `disproveCandidate` now shows every angle the cited line with up to 40 lines before and 25 after (redacted,
numbered, capped at 6000 characters, never from another file), and says that a check the voter assumes but cannot see is not a
refutation. `runDiscovery` passes `fileContents`. When the source cannot be shown (file unknown, line past the end, redaction changed
the line count) the prompt says so. Contract mode is unchanged: it already shows the verified span. `parseVote` reads a reply with
the hunter's reader, so a vote with one closing brace too many or too few is no longer lost. Pinned in `test/discovery-disprove.test.js`.

## What a run asks of the model, and what it does not ask twice (0.228.42)

- **`coverage.modelUse`** is always present: calls, characters sent and received, the token estimate (three characters a token),
  and `saved` (`fileReadingsCarried`, `panelVerdictsCarried`, `votesNotNeeded`). `--max-tokens` stops a run at the estimate.
- **A decided panel stops (`disprove.js` `decided`).** After each vote the panel tries every result the remaining votes could
  have, a failed call included; when none changes `[refuted, contested]` the rest are not asked. With three angles that is two
  agreeing votes. `outcomeOf` is the one definition of the outcome, used for the result and for this check, so the two cannot
  drift. `fullPanel: true` (`hunt --full-panel`) asks every angle, and contract mode always does (its objections are a record). A test runs all 27 patterns of three results against the full
  panel.
- **Panel verdicts are carried.** The votes are stored under a digest of every prompt the panel would send and replayed when it
  is unchanged, signed like the file readings (`memory.js`, its own label). A panel with a failed call is not stored. Grounding is
  recomputed. `forgetRefuted` drops them all.
- **Do not add a model call to a path that has a carried answer** without giving it a key in the memory: a second run over
  unchanged code makes no call at all, and a test pins that. Witness synthesis and fix proposals are not carried: each run with
  `--witness` or `--propose-fixes` asks again.

## Hardening after the premortem (0.228.19)

- **A verdict is not clean unless the whole function was read and nothing in it addresses the reviewer.** The ledger summary
  splits `examinedInPart` (no candidate on a function cut at 160 lines) and `examinedSuspect` (no candidate on a function whose
  own text matches `instructionLikeLine`) out of `examinedClean`; `fullyExamined` is `complete` with both at zero. A suspect
  verdict is not written to the memory, a partial one is written with `truncated` so a carried verdict stays partial. Report
  "functions with a verdict" and "examined clean" as different numbers: 0.228.18 printed 935 of 935 with 27 read in part.
- **Markers are tagged.** `markerTag` hashes the enclosed text; unit and fix prompts end every marker with `[tag]` and say so.
  `call-context.js` and `disprove.js` number every data line instead, and are not tagged.
- **`no-new-capability`** (`addedCapabilities`) runs after `signature` and before any further model call. It compares
  families of operation between the original function and the rewrite, with comments and string contents removed, and fresh
  import lines against the file's existing imports. A list, not a proof.
- **`compiles`** uses `fix/compile-check.js` when the caller passes `compileCheck`: Python's parser, `node --check`,
  `ghc -fno-code` (refused for a file with compile-time evaluation). Differential: failed only on a diagnostic the original
  lacks, unavailable when both fail alike. TypeScript has no checker there on purpose.
- **`--run-tests` is confined** (`runTestsOnPatchedCopy({ isolation })`: `host` stays the default for `fix/verify-patch.js`,
  the hunt passes `confined` or, with `--run-tests-unconfined`, `scrubbed`). Never add a path that falls back to `host`.
- **Cost.** `makeBudget` meters characters when given `usdPerMTokIn` and `usdPerMTokOut` and stops at `maxCostUsd`;
  `coverage.cost` carries the estimate. The older `costPerCallUsd` conversion remains.
- **Bench attribution.** Each row has `detectedBy` (`rules`, `hunt`, `both`) and the report `discovery.attribution`; only
  `addedByHunt` may be quoted as the hunt's contribution. The bench scopes each tree to the package that holds the fix
  (`materialise.mjs` `chooseScope`), so its trees are smaller than what a user hunts and the scope is chosen from the label.
- **Evidence.** `bench/independent/hunt-evidence/2026-12/index.json` holds the verdicts and counts of the hosted runs. Titles,
  reasons and locations of candidates are deliberately not in the repository (they describe possible weaknesses in other
  people's projects); the full records are in the operator's `~/.claude/agentic-security/hunt-evidence/`.

## Witness synthesis (`witness-synthesis.js`; `hunt --witness`)

The model writes only the description `posture/witness-gate.js` accepts (export, a `(target, input, env) => ...` call, an attack
input, a harmless input); the gate builds both programs, owns the effect check and decides `confirmed` or `lead` from two
sandboxed runs. `runDiscovery(ctx, { witnesses: { max } })` reports `witnesses` beside the findings and changes none of them (a
promotion audit record hashes its hypothesis). The oracle comes from the finding's CWE; for the generic input-handling classes
the model names one, which gives it no say in the result. A reply the builder refuses is sent back once with the reason. No
oracle, another language, no source or no model is a lead with no model call. The sandbox gets the target, its relative imports
(60 files, 2 MB) and the manifests above it; third-party packages are not installed, so a target that needs one stays a lead.
Calls count against the run's budget. Not measured on real findings yet.

**Python targets (0.228.41, `posture/witness-python.js`).** A `.py` target gets a Python program run with `python3 -I -B` in the same
sandbox. The call is `lambda target, input, env: ...` on one line; it and the two inputs are carried as string literals and compiled in
expression mode inside a scope that holds a few plain builtins and nothing of the program, so a call cannot name the token (the
JavaScript call is now refused for naming it too). Oracles: path traversal, command, code and markup injection, slow match, and
unsafe deserialization (a pickle or YAML payload that carries a command); no prototype oracle. The sandbox gets the target, the
package init file of every directory above it and the project modules it imports; a module is imported by its dotted name so relative
imports resolve. Packages installed for the machine's interpreter load; a missing one leaves a lead. `opts.witnesses.scanFindings`
(`hunt --witness-scan-findings`) sends `ctx.priorScan.findings` through the same gate, reported as `witnesses.scan`. The CLI prints
confirmed results and leads under separate headings. Tests: `test/witness-python.test.js` (in `test:posture`).

**Installed packages and stages (0.228.41).** `installedPackagesFor(target, scanRoot)` finds the project's `node_modules` directories
above the target, or a virtual environment's site-packages at the root, and `execution-proof.js` links or path-prepends them
(`opts.installed`); only a directory named `node_modules` inside the sandbox root can be a link. Each program writes one `STAGE`
line (`load-failed`, `no-export`, `loaded`, `called`, `call-threw`), which `tierFromRuns` uses to word a lead (`target-not-loaded`)
and never to set a tier.

**Measured (0.228.41, `bench/hunter-pilot/witness-rate.mjs`).** 50 development entries, 195 attempts on file-read candidates, small
model: 0 confirmed. 155 declined by the model (73 no checker fits, 82 not drivable by one direct call), 33 targets did not load
(25 for a missing third-party package), 6 ran with no effect. Of 15 candidates on the changed lines none was tested. A single
direct call is the wrong shape for most library defects; do not expect a confirmed tier on library code from this design. Threat: `THREAT_MODEL.md` 2c. Tests:
`test/witness-synthesis.test.js` (in `test:posture`).
