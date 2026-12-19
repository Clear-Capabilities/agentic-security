# Agentic discovery (hunt): contract

<!-- seo: title="Agentic discovery contract: the hunt report, its coverage block and what a candidate is" description="The fields the hunt command reports, the coverage block that stops a half-failed hunt reading as clean, and the rules that keep model proposals advisory." -->

**Maturity:** Preview (contract frozen)

`agentic-security hunt` asks a model for candidate weaknesses that no rule encodes, then sends every candidate back through the deterministic engine before reporting it. A candidate is a proposal. It is advisory, it never gates a build and it never writes `last-scan.json`. It needs a configured model endpoint. Stage context: [Discover](../discover/README.md). A model on your own machine: [local models](../guides/ollama.md).

## How a candidate becomes a result

The code is split into focus areas by call graph, and each area is hunted once per lens. Every candidate then passes three gates in order:

1. **Confirmation.** The taint engine looks for a flow at or within two lines of the candidate. The tier is `taint-confirmed`, `sink-adjacent` or `unconfirmed`, and the severity comes from the tier, so an unconfirmed candidate is `low`.
2. **Refutation.** A panel of model calls tries to refute the candidate on three angles: reachability, preconditions and sanitization. A majority of refuting votes removes a candidate the taint engine could not corroborate. Since 0.195.31 a `taint-confirmed` candidate is never removed by the panel: the votes are recorded, `refutation.overridden` is set, the candidate stays with its evidence-derived severity, and the coverage block counts it under `contestedConfirmed`. Mechanical evidence outranks a model opinion; the two are shown side by side, never merged. Each voter is shown the cited line with the lines around it (since 0.228.14); a check it assumes but cannot see is not a refutation.
3. **Judgement.** A candidate already in the last scan is a duplicate, and one a person marked as a false positive is suppressed.

## Command

```bash
agentic-security hunt [path] [--root <dir>] [--lens a,b] [--max-areas N] [--strategy units|files] [--max-units N] [--max-files N] [--changed-since <ref>] [--propose-fixes] [--max-fixes N] [--run-tests | --run-tests-unconfined] [--no-compile-check] [--test-timeout-ms N] [--witness] [--witness-scan-findings] [--max-witnesses N] [--max-llm-calls N] [--max-wall-ms N] [--max-candidates N] [--max-cost-usd N] [--usd-per-mtok-in N --usd-per-mtok-out N] [--max-tokens N] [--full-panel] [--focus-chars N] [--no-memory] [--forget-refuted] [--no-variants]
```

**Exit codes**

| Code | Meaning |
|---|---|
| `0` | The hunt ran, including a hunt in which every run degraded. Discovery is advisory and never gates |
| `2` | The project has more than 2000 source files. Narrow it with `--root` |

## The report

A compatibility test (`scanner/test/contracts/agentic-discovery.contract.test.js`) plays recorded model replies through the real pipeline and holds the report to the tables below in both directions.

**Report**

| Field | Meaning |
|---|---|
| `schema` | `agentic-security/discovery@1` |
| `focusAreas` | The areas planned, each with `id`, `label`, `files` and `size` |
| `runs` | One entry per area and lens, each with `focusAreaId`, `lens`, `degraded`, `reason` and `candidateCount` |
| `fresh` | Candidates that survived all three gates, in finding shape, with a `discovery` object |
| `verificationRecords` | One advisory verification record per fresh candidate. A taint-corroborated one is `inconclusive`, an uncorroborated one `not-run` |
| `duplicates` | Candidates the last scan already reported |
| `suppressed` | Candidates a person marked as a false positive |
| `refutedCandidates` | Candidates the panel refuted. These are raw candidates, not findings |
| `rootCauses` | `distinct`, `findings` and `groups`: the fresh candidates grouped by root cause (the same operation reported in several functions of one file, or a caller and the helper it calls). Each group has `id`, `size`, `basis`, `primary` and `members`, keyed by candidate `id`. Every candidate stays in `fresh`, unchanged (since 0.228.17) |
| `fixProposals` | Only with `--propose-fixes`: `attempted`, `notAttempted`, `byStatus` and `proposals`. A proposal has `status` (`passed-checks`, `failed-check`, `not-fixable-here`, `no-proposal`, `not-attempted`), `checks`, `failedCheck` and `reason` when it failed, and for a rewrite `file`, `function`, `from`, `to`, `replacement`, `diffStat` and `explanation`. `passed-checks` carries `notEstablished`, `compile` (`status` of `passed`, `failed` or `unavailable`, `tool`, `depth`, `reason`) unless `--no-compile-check`, and `tests` (`status`, `runner`, `isolation`, `reason`) with `--run-tests`. The checks, in order: `shown-as-is`, `scope`, `changed`, `parses`, `signature`, `no-new-capability` (the rewrite adds no kind of operation and no sensitive import the function did not have; since 0.228.19), `compiles`, `re-examined`, `closure`, `tests`. Nothing is applied (since 0.228.17) |
| `witnesses` | Only with `--witness`: `attempted`, `notAttempted`, `calls`, `byTier`, `byOutcome` and `results`, and with `--witness-scan-findings` a `scan` object of the same shape for the last scan's own findings. A result has `findingId`, `file`, `line`, `cwe`, `witnessTier` (`confirmed` or `lead`) and `witnessEvidence` (`outcome`: `confirmed`, `no-effect`, `witness-rejected`, `control-not-run`, `not-run`, `not-built` or `not-attempted`; `reason`; and for a witness that ran, `oracle`, `target`, `digest`, `backend`, `attack` and `control`). `confirmed` means a sandboxed attack run showed the effect and the control run executed and did not. A lead is not a verdict that the finding is wrong. The entries of `fresh` are not changed |
| `coverage` | The coverage block below |

**Coverage**

| Field | Meaning |
|---|---|
| `areasPlanned` | Focus areas the project was split into, at most the area ceiling |
| `areasHunted` | Areas where at least one lens run completed without degrading |
| `areasFullyHunted` | Areas where every lens run completed without degrading |
| `lensesPerArea` | Lenses that resolved for this run |
| `degradedRuns` | Runs that did not complete |
| `confirmedByTier` | Candidates per confirmation tier |
| `panelsRun` | Candidates that went through the refutation panel |
| `undecidedPanels` | Panels that returned no votes at all. These are not refuted |
| `contestedConfirmed` | Taint-confirmed candidates a model majority voted to refute; kept, with `refutation.overridden`, because mechanical evidence outranks the opinion (since 0.195.31) |
| `citationsDiscarded` | Candidates the hunter discarded because the cited file was not one it was shown or the cited line is past the file's end (since 0.195.31) |
| `rememberedRefutals` | Candidates skipped because an earlier run refuted them |
| `priorRuns` | Earlier runs in the memory, or `null` with `--no-memory` |
| `nextWave` | What to hunt next, from the memory, or `null` |
| `llmCalls` | Model calls made |
| `maxLlmCalls` | The call budget |
| `callsPerFinding` | Calls divided by fresh candidates, or `null` when there are none |
| `budgetExhausted` | `true` means the run is incomplete |
| `modelUse` | What the run asked of the model, always present: `calls`, `charsIn`, `charsOut`, `estimatedTokensIn`, `estimatedTokensOut` (characters at three a token, an estimate), `maxTokens` (the `--max-tokens` ceiling or null), `basis`, and `saved`: `fileReadingsCarried`, `panelVerdictsCarried` (verdicts replayed from the hunt memory with no call) and `votesNotNeeded` (panel votes that could not have changed a decided outcome) |
| `cost` | Only with `--usd-per-mtok-in` and `--usd-per-mtok-out`: `estimatedUsd`, `maxUsd`, `charsIn`, `charsOut` and `basis`. An estimate from characters sent and received; reasoning the model did not return is not counted (since 0.228.19) |
| `candidatesCapped` | Candidates not examined because of the candidate cap |
| `strategy` | `units` on a coverage-driven hunt (`--strategy units`), `files` on a file read (`--strategy files`); absent otherwise |
| `fileLedger` | File read only: `ranked` (source files the surface map ranked), `planned`, `read`, `failed`, `notRead`, `carried` (files whose earlier reading was reused because nothing about them changed; counted in `read`; since 0.228.41) and `stoppedBy`. A file that was not read is a gap, never a clean result (since 0.228.40) |
| `unitLedger` | Coverage-driven hunt only: `units`, `examinedClean`, `examinedInPart` (no candidate, on a function longer than one prompt shows), `examinedSuspect` (no candidate, on a function whose text reads like an instruction to a reviewer; never remembered), `examinedFlagged`, `failed`, `notExamined`, `blindSpots` (functions with no verdict), `complete`, `fullyExamined` (complete, and nothing in part or suspect), `carriedFromEarlierRuns`, `shownTruncated`, `stoppedBy` (`complete`, `unit-cap`, `budget`, `failed-units` or `no-model`), `engineFacts` and `next` (the first functions a later run examines). A run entry then names a function in `focusAreaId` and has `lens: "unit"` |
| `reasons` | Every coverage gap, in words |

With `--changed-since`, `unitLedger` also carries `scope` (`ref`, `base`, `unitsInScope`, `unitsOutOfScope`, `changedDirectly`, `callsChanged`) and its counts cover the scope alone. Outside contract mode a candidate the panel examined carries `refutation.callContext`: how many call sites of the cited function were found and shown, and how many helper and checker bodies were shown.

**The `discovery` object on a fresh candidate**

| Field | Meaning |
|---|---|
| `lens` | The lens that proposed it |
| `focusAreaId` | The area it came from |
| `confirmation` | The tier, the evidence, who probed and why it was not corroborated |
| `refutation` | The votes, the counts, and whether the panel was undecided |

## Rules that hold

- **Coverage is part of the output.** A hunt in which a model call failed, the budget ran out, candidates were capped or discarded, or the confirmation or refutation stage corroborated nothing says so in `coverage.reasons`. A hunt that found nothing because every run degraded is not a clean result, and the command says that in so many words.
- **A silent panel never refutes.** A panel that returned no votes leaves the candidate standing and counts it in `undecidedPanels`.
- **A citation must resolve** (since 0.195.31). A candidate's file must be one the hunter was shown (the focus area's files, or a file whose contents the run holds) and its line must exist in that file; a leading `./` is tolerated and nothing else is normalised. A candidate that fails this is discarded before confirmation and counted in `citationsDiscarded`, so a reply of invented locations does not read as a reply that found nothing.
- **Confirmed evidence outranks the panel** (since 0.195.31). A `taint-confirmed` candidate a majority voted to refute survives with `refutation.overridden: true`, its votes kept, its severity unchanged, and is counted in `contestedConfirmed`; it is not remembered as refuted, so a later run examines it again.
- **Severity comes from evidence.** An unconfirmed candidate is `low`.
- **A budget is a ceiling.** The call budget, the wall-clock limit and the candidate cap each stop the run and are reported, never applied quietly.
- **A candidate with no file and line is discarded and counted.** It has nowhere to point.
- **Nothing is called without an endpoint.** With none configured every run degrades and the report says so.

## What this does not do

<!-- limits-verified: 2026-12-13 -->

- **It does not find vulnerabilities.** It proposes candidates. The deterministic engine corroborates some of them. The rest are model opinions that survived a model panel.
- **It has no published precision or recall rate for the model's proposals.** The pipeline's decision logic is tested with recorded replies, and the hosted local-model job exercises the live path with a small model that proposed no candidate the gates accepted. One reading exists with a hosted frontier model and the per-function strategy, on small real projects: 4 of 20 unseen advisories detected against 1 of 20 for the rules alone, none on the three largest of those trees, and 42 of 79 surviving candidates judged real by one reader with 6 wrong. Twenty advisories chosen for tree size and one reader are a first reading, not a rate. Detail: [the independent bench](../../bench/independent/README.md#rounds-25-to-27-engines-022813-to-022818-the-per-function-hunt-with-a-hosted-model).
- **A confirmed candidate is a corroborated place to look.** For execution evidence use [exploit proof](../guides/exploit-proof-fabric.md).
- **It covers the languages the syntax-tree layer parses**, plus Nix configuration. Other files are not hunted.
- **A refuted candidate is remembered.** The memory skips it next time. If the model, the rules or the code changed, clear it with `--forget-refuted`.
- **The cap is 2000 source files.** Larger projects are not hunted at all, and the command exits 2.

## Flags

Moved here from `commands/scan.md` in 0.228.42, so the `/scan` command page no longer loads this table on every scan.

| Flag | Meaning |
| --- | --- |
| `--root <dir>` | Scope of the hunt. Capped at 2000 source files; narrow the root rather than raising the cap. |
| `--lens a,b` | Restrict to named lenses (`injection`, `authz`, `crypto`, `business-logic`, `feature-abuse`, `chained`, `wildcard`). |
| `--max-areas <n>` | Cap the call-graph partition (default 8). |
| `--strategy units` | Coverage-driven hunt: one model call per function with a small local view (the function, the heads of what it calls, the lines that call it, and what the rule engine recognised as a protection inside it). The report counts the functions with no verdict; a later run continues from them and skips unchanged functions already examined. |
| `--max-units <n>` | With `--strategy units`, examine at most this many functions in one run. |
| `--changed-since <ref>` | Examine only the functions edited since that git reference (committed, staged, unstaged and untracked), plus the functions that call an edited one. Selects the per-function strategy. The report says how many functions were left out; they are not examined, which is not the same as clean. A reference git cannot resolve stops the run with exit 2. |
| `--propose-fixes` | After the hunt, ask the model to rewrite the one function that holds each finding, and keep a rewrite only if it stays inside that function, still parses, keeps the function's parameters, and two model checks find no way the weakness survives. Since 0.228.19 a rewrite is also refused when it adds a kind of operation the function did not have (running a process, evaluating code built at run time, a network connection, reading a serialised object) or an import of such a module, and the patched file gets a syntax or compile check with tools that do not execute it (Python, JavaScript, Haskell without compile-time evaluation; `--no-compile-check` turns it off). Proposals are printed. Nothing is applied and the project's tests are not run. |
| `--max-fixes <n>` | With `--propose-fixes`, attempt at most this many (default 10). The calls count against the run's call budget. |
| `--run-tests` | With `--propose-fixes`, run the project's own tests on a throwaway copy with each rewrite applied, and compare per test with the unpatched tree. A newly failing test fails the proposal; a suite that cannot run leaves the proposal marked as untested, never as passed. This executes project code together with a rewrite a model wrote from that code, so the run is confined: writes only inside the throwaway copy, no network, a minimal environment, the usual credential folders unreadable. On a host with no working confinement the command stops with exit 2 and runs nothing. `--test-timeout-ms <n>` bounds each run. |
| `--run-tests-unconfined` | The same run with no confinement and a reduced environment (the caller's exported tokens are not passed on). The suite and the rewrite can still read files and use the network. Use it only on code you would run anyway. |
| `--witness` | After the hunt, ask the model for a small test call per finding and run it twice in the sandbox: once with an attack input and once with a harmless one. `confirmed` means the first run showed the defect and the second did not; anything else is a `lead` with the reason, never a rejection. This executes the project's own file, confined (no network, writes only in a throwaway directory), and does nothing where no confinement is available. JavaScript and Python targets, six kinds of effect each (Python has unsafe deserialization in place of prototype pollution). No package is installed or fetched for a test: the run sees the packages the project already has (its `node_modules` directories, or a virtual environment at the project root) and the ones the machine's Python has, and a target that needs one that is missing stays a lead that says so. Findings are not changed. |
| `--witness-scan-findings` | Implies `--witness`, and also sends the findings of the last scan of this project (rules and data flow) through the same test, reported in their own block. Run a scan first. |
| `--max-witnesses <n>` | With `--witness`, attempt at most this many, most severe first (default 10). The calls count against the run's call budget. |
| `--max-files <n>` | With `--strategy files`, read at most this many files, in the surface map's order (default 40). |
| `--focus-chars <n>` | With `--strategy files`, off by default: a file longer than this many characters is shown as its opening lines and its highest-ranked functions, each gap marked, and counts as read in part. It sends fewer tokens and finds less: at 30000 a small reader found 5 of 50 development entries against 7 of 50 for whole files. |
| `--max-llm-calls <n>` | Hard ceiling on LLM calls for the run (default 200). Exhaustion marks the run INCOMPLETE. |
| `--max-candidates <n>` | Cap candidates entering confirmation and refutation (default 50). Each costs three more calls. |
| `--max-wall-ms <n>` | Wall-clock ceiling for the run (default 15 min). |
| `--max-tokens <n>` | Ceiling on the estimate of tokens sent and received (characters at three a token; reasoning the model did not return is not counted). Exhaustion marks the run INCOMPLETE. |
| `--full-panel` | Ask every panel angle. By default a vote that cannot change a decided panel is not asked for, and a verdict on unchanged code is reused from the hunt memory. |
| `--max-cost-usd <n>` with `--usd-per-mtok-in <n> --usd-per-mtok-out <n>` | Dollar ceiling, metered: each call is priced from the characters sent and received at your prices per million tokens, and the run stops when the estimate reaches the ceiling. The report prints the estimate. It counts three characters a token and cannot see reasoning the model did not return, so leave a margin. |
| `--max-cost-usd <n>` with `--cost-per-call-usd <n>` | The older form: the ceiling is converted to a number of calls. `--max-cost-usd` with neither kind of price stops with exit 2 (before 0.228.19 it was accepted and enforced nothing). |
| `--no-memory` | Do not read or write the cross-run memory (the scanned root's egress and redaction policy still apply). |
| `--forget-refuted` | Clear remembered refutations before the run (a model, ruleset or the code changed). |
| `--endpoints a,b` | A comma-separated endpoint list turns on consensus across models. |
| `--no-variants` | Do not generate adversarial variants. |
| `--contract <contract.json>` `--ledger <file>` | Contract-aware mode: the hunter and the refutation panel see the verified context bundles of `context build`, every candidate is qualified against the contract, and only an evidence-grounded blocker removes a candidate. Opt-in; no paid call, live access or execution authority is added. |
