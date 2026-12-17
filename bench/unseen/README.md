# Unseen set

Accuracy on code nobody on this project has read. This is the instrument every recall and precision change is judged on.

`bench/independent/` is split by a hash of the upstream project, and its development part has been studied for many rounds. A
figure that mixes that part in describes code the engine was fitted to. This set is split by **time**: an advisory is in it only if
it was published on or after the cutoff in `protocol.json` and sits in no other manifest.

## What counts

Scoring is **paired**. Each entry is scanned at the vulnerable commit and at the fixed commit, and gets one verdict:

| Verdict | Meaning | Counted as |
| --- | --- | --- |
| `detected` | reported on the lines of the change in the vulnerable version, gone from the fixed one | true positive |
| `undiscriminated` | the same report on both versions | false positive and false negative |
| `post-only` | reported on the fixed version alone | false positive and false negative |
| `missed` | nothing of the labelled weakness class on the lines of the change | false negative |

Paired recall is `detected / scored`. Paired precision is `detected / (detected + undiscriminated + post-only)`. A language with
fewer than 30 scored entries reports counts and no rate. An entry that could not be fetched or scanned is unscored: it is in no
denominator and is never a miss.

## Commands

```bash
cd scanner
npm run bench:unseen:intake                  # pull advisories published since the cutoff
npm run bench:unseen:check                   # the manifest obeys the protocol (exit 0 valid, 1 not)
npm run bench:unseen -- --sizes              # entries per language against the minimum sizes
npm run bench:unseen -- --materialise        # fetch the vulnerable and fixed trees
npm run bench:unseen -- --score --label=<name> --deep
npm run bench:unseen -- --score --label=<name> --deep -- --discovery --discovery-provider=mlx --discovery-model=<model>
```

## Rules

1. A scoring run is a ledgered read. It appends a `start` line and a `report` line to `ledger.jsonl`. A report is never overwritten.
2. A report under `runs/` holds aggregates and one verdict row per entry (id, language, weakness class, tier, verdict). It never
   holds a path, a line, finding text or source. The runner's own chunk files do hold those, so they are written outside the
   repository (`~/.cache/agentic-security/unseen-runs/<label>/`) and are not to be opened for the entries that were missed.
3. Nobody reads the code, the fix or the advisory text of an unseen entry to design a detection. Work on misses uses the development
   part of `bench/independent/` only.
4. The cutoff moves forward by a dated roll that retires the scored entries into development data. Targets change only by a dated
   amendment in `protocol.json`.
5. Results from different models are labelled by model and are not compared as like for like.

## Honest limits

- The trees are the package around the changed files, not the whole repository (see `bench/independent/materialise.mjs`).
- Matching is by weakness class within three lines of the change. A correct report worded as another class is a miss here.
- Paired scoring understates recall when the fixed version still holds a second real defect of the same class on the changed lines.
- An advisory published after the cutoff can describe code written long before it. "Unseen" means unread by this project, not new.
