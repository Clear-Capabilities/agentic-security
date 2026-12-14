# CI setup

**Maturity:** GA. See the [capability registry](../capabilities.yaml) and the [maturity model](../how-it-works/maturity-model.md).

**Goal:** gate every pull request so a new critical (or high) vulnerability
can't merge — and, optionally, block risky deploys from your own terminal.

**Prerequisites:** a git repository with a CI provider. Commands are shown as
Claude Code (`/agentic-security:setup …`); the generator also runs from the
bare CLI.

---

## Generate a CI gate

```text
/agentic-security:setup --ci
```

It auto-detects your provider (or set `--provider github|gitlab|circleci|buildkite|jenkins`),
picks a severity threshold (`--fail-on critical|high|medium`), and does a
**dry-run by default** — nothing is written until you add `--apply`.

- **GitHub Actions** is generated inline.
- **GitLab / CircleCI / Buildkite / Jenkins** come from `scripts/ci-templates/`.

The generated job runs a baseline-aware scan on the PR, writes SARIF (so
findings show in your provider's security UI), posts a findings comment, and
sets the job's exit status from the scan's exit code (`3` critical, `2` high,
… — see [scanning](scanning.md#exit-codes)).

---

## GitHub Actions — the shortcut

If you're on GitHub, the fastest path is the committed reusable workflow. Copy
[`docs/examples/security.yml.example`](../examples/security.yml.example) to
`.github/workflows/security.yml` in your repo:

```yaml
name: Security scan
on:
  pull_request: {}
  push:
    branches: [main]
jobs:
  security:
    permissions:
      contents: read          # checkout
      security-events: write  # upload SARIF to the Security tab
      pull-requests: write    # post the findings comment
    uses: Clear-Capabilities/agentic-security/.github/workflows/scan.yml@main
    with:
      fail-on: critical
      baseline: ${{ github.event.pull_request.base.sha || 'HEAD~1' }}
      output-sarif: 'true'
```

`baseline:` makes the gate diff against the PR's base, so it fails only on
*newly introduced* findings — which is what makes it adoptable on a repo that
isn't clean yet.

---

## The baseline-then-gate workflow for existing repos

A repo with pre-existing findings shouldn't fail its first CI run on all of
them. Snapshot them once, then gate only on regressions:

```bash
# once, committed to the repo:
npx @clear-capabilities/agentic-security-scanner@latest scan . --set-baseline
```

With a baseline in place (or the `baseline:` input above), CI reports only what
each PR *adds*. Pay the existing debt down over time; don't let new debt in.

---

## Assurance modes: `--assurance advisory|standard|strict`

`--assurance` is a flag on `ci` only — there is no `scan --assurance`. It
takes three modes: `advisory`, `standard` (the default), or `strict`.

`advisory` and `standard` are mechanically identical: neither ever prints a
gate line, and neither fails the build over scan health by itself — an
incomplete scan is still surfaced (see the `scan-health=` line below), just
not turned into a build failure. Only `strict` gates, and only when the
analysis itself didn't complete cleanly (an analyzer failed, timed out, was
skipped, or — with provenance in play — a finding's provenance couldn't be
resolved). That's independent of `--fail-on`: a `strict` scan with zero
findings can still fail the build if the scan itself was incomplete.

Real captured output from 0.228.20 (captured with
`agentic-security` on `PATH` after `npm install -g
@clear-capabilities/agentic-security-scanner`; `npx
@clear-capabilities/agentic-security-scanner ci examples/demo-app --assurance
strict` produces the identical output without installing anything):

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

The severity gate fails (the demo app is vulnerable on purpose) and the assurance gate passes. Scanned from a folder with
no git history, the same project fails the assurance gate and says why:

```text
[ci] assurance gate FAILED (mode=strict): strict mode requires complete finding provenance; 21/33 finding(s) have status outside [complete, uncommitted] — reason: all of them are "not a Git repository". strict mode resolves finding provenance from git history, so it requires a real git repository (a GitHub "Download ZIP" extracts without one). Run `git init && git add -A && git commit -m init` in the scanned directory, point the scan at a real `git clone`, or drop --assurance strict for standard/advisory.
```

### Security gate failure vs. assurance failure

Those two runs show both failure classes, and they need different
fixes:

- **`fail-on=critical  scan-exit=3`** — the severity gate. Real
  vulnerabilities were found at or above your `--fail-on` threshold. Fix:
  triage and remediate the findings — see
  [Fixing vulnerabilities](fixing-vulnerabilities.md).
- **`assurance gate FAILED (mode=strict)`** — the assurance gate. The
  analysis itself didn't finish, so the scan can't vouch for its own
  completeness — independent of how many (or how few) findings it turned
  up. Fix: investigate why an analyzer failed, timed out, or was skipped,
  rather than triaging findings — see
  [Scan health troubleshooting](../troubleshooting/scan-health.md).

---

## Block risky deploys locally

CI catches things at merge time. The pre-deploy gate catches them at deploy
time, in your own terminal:

```text
/agentic-security:setup --predeploy
```

It intercepts `vercel` / `fly` / `wrangler` deploys and blocks them on open
critical or CISA-KEV findings. Sub-commands: `install` (default), `check`,
`status`, `off`.

---

## Recurring CVE checks

To catch CVEs disclosed *after* your code merged, schedule the CVE watcher.
`scripts/ci-templates/cve-watch.github-actions.yml` is a ready-made cron
workflow; `/agentic-security:supply --cve-alerts` will also help you wire it in.

---

## Haskell and Nix in CI

Nothing extra is needed to gate a Haskell or Nix project: `ci` scans it with the other languages. Two settings matter:

- **`--assurance strict`** fails the build when the analysis was incomplete, which for these languages includes a source the
  parser could not read, a disabled required analyzer, a stale or malformed resolved export, a missing advisory snapshot and a
  selected evaluation that did not run. Provide a snapshot (`AGENTIC_SECURITY_HACKAGE_ADVISORIES`,
  `AGENTIC_SECURITY_NIX_ADVISORIES`) to make a dependency check possible in CI.
- **Evaluation stays off** unless you set `AGENTIC_SECURITY_NIX_EVAL=1` and a target; a default CI scan never starts `nix`.

This repository's own CI, for reference: the `language-suites` job runs `test:haskell`, `test:nix`, `test:language`, the support
registry freshness check and the offline stress suite, each step with a deadline; `language-tools-ghc` installs a pinned GHC
and runs the criteria that need a compiler; `nixos-runtime` installs a pinned Nix and is informational. The first two are
required checks.

## What CI gating does not do

<!-- limits-verified: 2026-10-19 -->

- **It writes nothing until you apply it.** `setup --ci` is a dry run by default.
- **Only GitHub Actions is generated inline.** The other providers come from the templates in `scripts/ci-templates/`, which you review before use.
- **A pull request scan compares against a base.** With no baseline ref it runs a full scan and says so; it then gates on everything it finds, not only what the pull request changed.
- **A passing gate is not a clean result.** The severity gate reads findings. Whether the analysis finished is the separate assurance gate, and only `--assurance strict` fails on it.

## Related

- [Scanning](scanning.md) — modes and exit codes the gate relies on
- [Fixing vulnerabilities](fixing-vulnerabilities.md) — what to do with a
  severity-gate failure
- [Finding provenance](finding-provenance.md) — `ci` resolves provenance by
  default (unlike plain `scan`), which feeds `--assurance strict`'s
  completeness check
- [SBOM & AI-BOM](sbom-and-ai-bom.md) · [Compliance](compliance.md)
- [Configuration & env vars](../reference/configuration.md)
