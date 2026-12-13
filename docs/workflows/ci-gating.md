# CI gating

<!-- seo: title="CI gating for AI-written code: a severity gate and an assurance gate" description="Gate pull requests on new findings and on whether the analysis itself finished, with baselines so the gate is adoptable on a repository that is not clean yet." -->

**Maturity:** GA

A pull request gate has two jobs, and Agentic Security keeps them separate:

1. **Severity gate.** Fail when a new finding at or above `--fail-on` appears.
2. **Assurance gate.** Fail (in `strict` mode) when the analysis did not complete, so an incomplete scan can never pass as green.

## Generate the job

```text
/agentic-security:setup --ci
```

It detects your provider (or take `--provider github|gitlab|circleci|buildkite|jenkins`), picks a threshold (`--fail-on critical|high|medium`), and is a dry run until you add `--apply`. The generated job runs a baseline-aware scan on the pull request, writes SARIF so findings appear in your provider's security UI, posts a findings comment, and sets the exit status from the scan.

On GitHub, the fastest path is the reusable workflow; copy [`security.yml.example`](../examples/security.yml.example). Full detail: [CI setup](../guides/ci-setup.md).

## The command underneath

```bash
agentic-security ci . --assurance strict
```

Captured output from 0.228.20, with both gates in one run (the severity gate fails, the assurance gate passes):

```text
[ci] full scan (no baseline ref detected)
[ci] 33 findings — 1 critical · 4 high · 8 medium · 8 low · 12 info
[ci] 11 possible issues not shown, from 9 rules with no confirmed finding in measurement on real projects. Show them: --include-possible
[ci] scan-health=complete
[ci] artifacts: .agentic-security/findings.{json,sarif,junit.xml}
[ci] fail-on=critical  scan-exit=3
[ci] assurance gate PASSED (mode=strict)
```

The same project scanned from a folder with no git history fails the assurance gate, and says why:

```text
[ci] assurance gate FAILED (mode=strict): strict mode requires complete finding provenance; 21/33 finding(s) have status outside [complete, uncommitted] — reason: all of them are "not a Git repository". strict mode resolves finding provenance from git history, so it requires a real git repository (a GitHub "Download ZIP" extracts without one). Run `git init && git add -A && git commit -m init` in the scanned directory, point the scan at a real `git clone`, or drop --assurance strict for standard/advisory.
```

## Adopting it on a repository that is not clean

- **Baseline:** `scan . --set-baseline` snapshots existing findings; the CI gate diffs against the pull request's base so it fails only on *newly introduced* findings.
- **Assurance mode:** start with `standard` (reports scan health, never fails on it) and move to `strict` once your feeds and analyzers are reliably complete. See [assurance modes](../trust/assurance-modes.md).

## Beyond the pull request

- `setup --predeploy` blocks `vercel`, `fly` and `wrangler` deploys on critical findings.
- `setup --bodyguard` intercepts insecure AI-written edits before they reach disk.
- Exit codes and report formats: [Scanning](../guides/scanning.md#exit-codes).

## What a green gate means

A passing `strict` gate means no new actionable findings at your threshold *and* a complete scan. It does not mean the code is safe; see [trust and limitations](../trust/trust-and-limitations.md).
