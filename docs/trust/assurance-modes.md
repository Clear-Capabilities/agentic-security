# Assurance modes

<!-- seo: title="Assurance modes: gate CI on whether the analysis finished" description="advisory, standard and strict assurance modes on agentic-security ci: separate a severity gate failure from an incomplete-analysis failure." -->

**Maturity:** GA

CI can fail for two unrelated reasons, and Agentic Security keeps them apart:

- **The severity gate.** Real vulnerabilities were found at or above `--fail-on`. Fix the code.
- **The assurance gate.** The analysis itself did not finish cleanly, whatever it found. Investigate the scan.

`--assurance` exists on `ci` only. There is no `scan --assurance`.

## The three modes

| Mode | Behavior |
|---|---|
| `advisory` | Reports scan health. Never fails the build over it. |
| `standard` (default) | Mechanically identical to `advisory`. |
| `strict` | Fails when `scanHealth.status` is not `complete`, or when a finding that has an origin in git history could not be traced to it. A finding with no origin commit by construction (an unpinned dependency, a missing lockfile, a policy or configuration state) is not counted, since 0.228.20. |

## Captured output

Real output from `agentic-security ci examples/demo-app --assurance strict` on 0.228.20:

```text
$ agentic-security ci examples/demo-app --assurance strict
[ci] full scan (no baseline ref detected)
[ci] 33 findings — 1 critical · 4 high · 8 medium · 8 low · 12 info
[ci] 11 possible issues not shown, from 9 rules with no confirmed finding in measurement on real projects. Show them: --include-possible
[ci] scan-health=complete
[ci] artifacts: .agentic-security/findings.{json,sarif,junit.xml}
[ci] fail-on=critical  scan-exit=3
[ci] assurance gate PASSED (mode=strict)
```

Two gates in one run:

- `fail-on=critical  scan-exit=3` is the severity gate. It fails here: the demo app is vulnerable on purpose.
- `assurance gate PASSED (mode=strict)` is the assurance gate.

When the assurance gate fails, its line gives the reason. The same project scanned from a folder with no git history:

```text
[ci] assurance gate FAILED (mode=strict): strict mode requires complete finding provenance; 21/33 finding(s) have status outside [complete, uncommitted] — reason: all of them are "not a Git repository". strict mode resolves finding provenance from git history, so it requires a real git repository (a GitHub "Download ZIP" extracts without one). Run `git init && git add -A && git commit -m init` in the scanned directory, point the scan at a real `git clone`, or drop --assurance strict for standard/advisory.
```

Before 0.228.20 this page showed the gate failing on the demo app with `EPSS exploit-probability data is stale (20745 day(s) old)`. That was a defect, not a property of the machine: a cached score was never refreshed, and one with no recorded date was aged against 1970. A cached score older than a day is now fetched again before it is used.

## Choosing a mode

- Use `strict` where a clean result is used as a release signal. It makes "the scan did not finish" a failure instead of a footnote.
- Use `standard` or `advisory` while you are adopting, or where a flaky feed must not block merges. The condition is still printed.

## What assurance modes do not do

<!-- limits-verified: 2026-10-19 -->

- **They do not gate on findings.** `strict` fails only on an incomplete analysis or an untraced finding origin, as in the table above. Whether real vulnerabilities fail the build is the separate severity gate, `--fail-on`.
- **`standard` is not a middle setting.** It behaves exactly like `advisory`; only `strict` can fail the build over an incomplete analysis.
- **`--assurance` exists on `ci` only.** `scan` has no such flag, so a local scan never fails on completeness by itself.
- **A `complete` status is not a clean bill.** It says the analyzers finished, not that nothing is wrong. See [trust and limitations](trust-and-limitations.md).

## Go deeper

- [Walkthrough: assurance modes](../walkthroughs/assurance-modes.md)
- [CI setup](../guides/ci-setup.md)
- [Scan health](scan-health.md)
