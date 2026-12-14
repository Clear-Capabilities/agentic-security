# CLI reference

Every command runs as `npx @clear-capabilities/agentic-security-scanner@latest <command>`
(or, if installed, `agentic-security <command>`). In Claude Code the common ones
have slash-command equivalents (`/agentic-security:<name>`).

This page is a map; the task guides in [`../guides/`](../guides/) show each in
context. Run `agentic-security help` for the live, in-CLI flag listing.

---

## Commands

| Command | What it does |
|---|---|
| `secure [path]` | Smart router — inspects project state and names the single best next action. `--launch` for pre-deploy intent, `--run` to auto-execute, `--json` to pipe. |
| `scan [path]` | The full SAST + SCA + secrets + IaC + LLM sweep. The workhorse — see options below. |
| `ci [path]` | Baseline-aware CI scan: auto-detects the PR base ref, writes SARIF + JUnit + JSON, applies the `--fail-on` policy. Provenance resolution is **on** by default here (unlike `scan` — see Provenance below). `--assurance advisory\|standard\|strict` (default `standard`) is this command's own incomplete-analysis gate: `strict` fails the build when any analyzer failed, timed out, or was silently skipped, independent of `--fail-on`. |
| `fix --finding <id>` | Show (`--preview`) or apply (`--apply`) a fix for one finding. |
| `undo` | Revert the most recent applied fix. `--list` shows history; `--all` reverts everything; `--compact` archives terminal entries. |
| `accept --finding <id>` | Soft-suppress a finding for 30 days. |
| `compliance` | Assess the last scan against a framework. `--list`, `--walkthrough <id>`, `--gap`, `--privacy`, `--format cli\|json\|md`, `--fail-on gap`. See [compliance guide](../guides/compliance.md). |
| `supply [--check\|--sbom\|--cve-alerts\|--license\|--vex <image-archive>]` | Supply chain: SCA + SBOM + CVE alerts + license analysis. `--vex <image-archive>` emits a VEX statement (affected/not affected/fixed/under investigation) per advisory for a scanned image artifact — see [Source-to-artifact provenance](../guides/artifact-provenance.md). |
| `triage exploit <id> --prove` | Execute a bounded, serialized reproducer for one finding inside the confined sandbox; requires 3/3 reproduction plus an independently re-run replay before reporting `EXPLOIT_CONFIRMED`. See [Exploit proof](../guides/exploit-proof-fabric.md). |
| `repair plan\|run\|show\|resume\|cancel\|verify\|export\|artifact\|staging\|observe\|import\|recipes` | Contract-driven repair (Labs): build an executable contract for one SQL injection, object-authorization, server-side request forgery, path traversal, password-storage, vulnerable npm dependency, leaked-credential, workflow or infrastructure-exposure finding from an application profile, then judge candidate patches against it in the trust boundary (`run --allow-execution`; `--apply` writes through the same apply service as `fix --apply`). A profile may declare a schema migration, whose deployment window, rollback and forward recovery are checked. `artifact` checks a built image, `staging` binds it to a deployment receipt and re-runs the checks on it, and `observe` records post-merge observations. See [Contract-driven repair](../guides/verified-remediation.md) and the [repair contract reference](repair-contract.md), which also lists its own exit codes (0 to 4). |
| `proof [--id <finding>]` | Lower-level entry point into the same proof fabric `triage exploit --prove` calls — the evidence-state ladder from `CANDIDATE` to `FIX_VERIFIED`. See [Exploit proof](../guides/exploit-proof-fabric.md). |
| `rules synthesize\|evaluate\|promote\|status\|rollback <finding-id>` | Turn one confirmed, proven finding into a reviewed, promoted deterministic detection rule: synthesize a candidate, score it on a mutated corpus, promote (or roll back) through an append-only, hash-chained lifecycle ledger. See [Rule compiler](../guides/rule-compiler.md). CLI-only, no slash-command equivalent. |
| `setup [dir]` | Install the `/security-*` shortcut commands into a project. |
| `harness [path]` | Multi-harness config audit: scans `.claude/`, `.cursor/`, `.codex/`, `.gemini/`, and more. `--include-home` also sweeps `~/`. |
| `hunt --root <dir>` | LLM discovery over the call-graph partition (advisory; needs `AGENTIC_SECURITY_LLM_ENDPOINT`). `--lens a,b` narrows the angles. CLI-only. |
| `context build\|inspect\|diff\|review\|status\|eval\|verify\|export\|cleanup` | Deterministic Context Intelligence: resolve entry points, write one inspectable hash-bound context bundle each (`build`, no model, no network), and optionally run focused single-call reviews over them (`review`, needs `AGENTIC_SECURITY_LLM_ENDPOINT`, advisory). Opt-in and additive: the default scan and `hunt` are unchanged. See [Context Intelligence](../guides/context-intelligence.md). |
| `fleet init\|scan\|status\|resume\|query --depends-on <repo-id>` | Scan a declared set of repositories (`fleet.yaml`) in one invocation — bounded concurrency, resumable — and query which repositories depend, directly or transitively, on a given one. See [Fleet](../guides/fleet.md). CLI-only. |
| `digest --slack <url>` | Post a security digest to Slack (or `--discord <url>`). Reads the last scan. |
| `cve-watch --root <dir>` | One-shot check for new CVEs against installed dependencies. |
| `verify [--finding <id>]` | Re-run the verifier loop on last-scan findings. `--live --target <url>` executes PoCs. |
| `attest [--id <finding>]` | Write signed evidence bundles to `.agentic-security/attestations/`. `--provenance [<finding-id>]` signs [finding-provenance](../guides/finding-provenance.md) records instead of ordinary finding evidence — bare `--provenance` signs every finding that has one, `--provenance <finding-id>` scopes to one (note: this is a *different* argument shape from `--id` above, and from `scan`'s own `--provenance <standard\|deep>` — `attest --provenance deep` looks for a finding literally named `deep`, not a mode). |
| `verify-attestation <bundle.json> --public-key <path>` | Verify a signed bundle (finding evidence, a run attestation, or a provenance record — auto-detected) with only the public key. Exits `0` valid, `1` invalid. |
| `scan-baseline --current <f> --previous <f>` | Finding-level diff between two scan JSON outputs. |
| `explore [path] [--port <n>] [--keep-open]` | Serve the already-scanned Data Flow Explorer graph as a local, read-only, loopback-only web UI. Needs a scan with `AGENTIC_SECURITY_LINEAGE_DEEP=1` first — see the [Data Flow Explorer guide](../guides/data-flow-explorer.md). CLI-only, no slash-command equivalent. |
| `dataflow export\|diff\|scenario apply\|impact assess\|observations import\|observations list\|twin` | Export the Data Flow Explorer graph (png/pdf/svg/json/csv/html/dpia/ropa/briefing/recipients/coverage), diff two scans, simulate a hypothetical change, assess blast radius, or layer in runtime observations. See the [Data Flow Explorer guide](../guides/data-flow-explorer.md). |
| `dataflow view\|contracts\|sink-query\|plan-cuts`, `witness build\|verify` | Opt-in graph precision commands (Preview): a typed graph view with SCC condensation, boundary contracts bound to parsed consumers, demand-driven reverse taint for one sink, hypothetical control placement, and signed replayable path witnesses. None runs during a default scan. Every report carries a completion status (`complete`, `partial`, `cancelled`, `unavailable`, `invalid`) and never turns "no modeled path" into "no vulnerability". Exit `0` report produced, `1` nothing usable or verification failed, `2` usage. See [graph precision](../security-graph/graph-precision.md#commands). |
| `governance propose-edit --patch <file.json> [--yes]` | Propose a validated, reviewable edit to `recipient-profiles.json` (preview → confirm → audit-logged write). |
| `remediation open\|update\|verify\|accept-risk\|reopen-check\|list` | Track a remediation item against a blast-radius assessment. Closing it requires a clean rescan or an explicitly permitted manual attestation; a later regression reopens it automatically. |
| `federate declare\|list` | Declare (or list) a link between a node in this repo's scanned graph and a node in a separately-scanned remote repo's graph — each repo's graph stays its own separate, unmodified artifact. |
| `runtime ingest\|status\|reconcile\|query` | Ingest runtime telemetry (`--adapter native-jsonl\|otel-json\|envoy-access-log\|k8s-audit-log\|http-access-log`), correlate it against the scanned Data Flow Explorer graph, and report an honest `complete`/`partial`/`unavailable` assurance status. See [Runtime-Corroborated Security Twin](../guides/runtime-twin.md). |
| `image scan\|verify <archive-or-digest>` | Scan a built container image archive (OCI/Docker tar) for inventory, vulnerabilities (reusing the SCA pipeline), and layer secrets, or verify its signature/DSSE attestation. Never executes the image. See [Source-to-artifact provenance](../guides/artifact-provenance.md). |
| `provenance trace <archive-or-digest> [--source <dir>]` | Build an image artifact's provenance graph (Git Commit → Build → OCI Digest → SBOM Component → Finding → Deployment) and, with `--source`, detect drift between a source fix and what's still deployed. See [Source-to-artifact provenance](../guides/artifact-provenance.md). |
| `reset` | Wipe accumulated learned state under `.agentic-security/` (preserves operator-authored config). `--yes`, `--keep <...>`. |
| `export [--root <dir>] --out <dir>` | Copy every present state artifact (regardless of classification) to `<dir>`, plus an `export-manifest.json` with per-item `{name, classification, retentionClass, status, sha256}`. |
| `legal-hold add --artifact <name> --owner <id> --reason <text> [--expires <date>]` | Place a legal hold on a state artifact, blocking its deletion by `reset`. `expires` is optional — omit for an indefinite hold. |
| `legal-hold remove --artifact <name>` | Lift a hold. |
| `legal-hold list [--all]` | List active holds (`--all` includes expired/removed ones). |
| `mcp` | Start the MCP stdio server. See [MCP tools](../../scanner/src/mcp/CLAUDE.md). |
| `version` / `banner` | Print the version / the mascot lockup. |

Pro/advanced: `org-scan`, `triage list\|assign\|trend`, `rules validate`,
`packs list`, `rule list\|test`, `tickets sync`, `validator-cache`,
`rule-synth`, `profile set\|show`.

---

## Key `scan` options

**Scope**

| Flag | Effect |
|---|---|
| `--only sast\|sca\|secrets` | Limit to one pillar |
| `--changed-since <ref>` / `--pr [ref]` | Scan only files changed since a git ref |
| `--pack <name>` | Focus a curated rule pack: `owasp-top-10`, `cwe-top-25`, `llm-security`, `supply-chain` (repeatable) |

**Baseline**

| Flag | Effect |
|---|---|
| `--set-baseline` | Snapshot current findings as the baseline |
| `--since-baseline` | Show only findings not in the baseline |
| `--baseline <ref>` | (ci) diff against a git ref |

**Output**

| Flag | Effect |
|---|---|
| `--format <fmt>` | `cli` · `json` · `md` · `sarif` · `stix` · `junit` · `csv` · `html` · `cyclonedx` · `spdx` · `pbom` · `aibom` · `aibom-md` |
| `--output <file>` | Write to a file instead of stdout |
| `--machine-output` | Always write `.agentic-security/findings.{sarif,json,csv}` |
| `--verbose` | Include fix bodies + taxonomy |

**Filtering / triage**

`--firehose` (show all, ignore confidence), `--honest` (≥0.9 only),
`--confidence <0..1>`, `--exposed-only`, `--mitigated-only`,
`--unreachable-only`, `--sca-reachable-only`, `--hide-proven-safe`,
`--persona <name>`.

`--include-possible` (on `scan` and `ci`): also list, count and gate on the possible tier. Each rule's findings were sampled on
maintained open-source projects and labelled; a rule with no real finding in its sample is tier `possible`, and its findings are
left out of the default list, the counts and the exit code. They are never dropped: the human formats print how many were left
out, and JSON carries them in full as `possibleFindings`. Every finding carries `reviewTier` (`main` or `possible`).

**CI policy**

`--fail-on critical|high|medium|low|none` (default `critical`),
`--fail-on-new` (block only newly introduced findings),
`--policy <file.rego>` (policy-as-code gate).

**Network / reproducibility**

`--no-network` / offline, `--deterministic` (stable sort, no network,
lockfile-checked), `--incremental` (reuse taint summaries).

**Provenance** (which commit introduced each finding; see the
[finding provenance guide](../guides/finding-provenance.md)). `scan` defaults
provenance **off** — pass `--provenance` (or any other provenance-shaped flag
below) to turn it on. `ci` defaults provenance **on**, no flag needed.

`--provenance <standard|deep>`, `--no-provenance`, `--provenance-since <ref>`,
`--provenance-timeout <ms>`, `--include-author-email`,
`--pseudonymize-authors`, `--require-provenance` (flags unresolved provenance
as a scan-health condition; `ci`'s own `--assurance strict` — see the
`ci` row above — is what can actually fail the build on it).

---

## Haskell and Nix behavior of these commands

| Command | Behavior for Haskell and Nix |
|---|---|
| `scan` | Finds `.hs` / `.lhs` / `.hs-boot` / `.hsc` / `.nix` / `flake.lock` and the Haskell manifests by file type. `--since-baseline` filters every bucket (code, secrets, supply chain). |
| `fix --finding <id>` | Routes to the Haskell or Nix fixer (tiered, rescan-gated). For a dependency finding: raises the declaring bound (Hackage) or, with **`--to <ref>`**, retargets a flake input. `--preview` writes nothing; `--apply` writes only after every gate passes. A finding with no verified fix exits `4` and says why. |
| `undo` | Restores a language fix byte for byte (the same history as every other fix). |
| `hunt` | Includes `.hs`, `.lhs` and `.nix`. With no model configured it reports every run as degraded and says the result says nothing about the code; it exits `0` because it is advisory. |
| `ci --assurance` | `strict` also fails on language-analysis conditions (unreadable sources, a disabled required analyzer, a stale or malformed export, a missing advisory snapshot, a selected evaluation that did not run). |
| `compliance`, `dataflow export`, `attest` | Use the language findings and flows like any other: no separate flag. |

New environment variables and files are in [Configuration](configuration.md#haskell-and-nix).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | clean |
| `1` | highest severity low/medium |
| `2` | high present |
| `3` | critical present |
| `4` | the scan errored |

The `compliance` subcommand differs: `0` report produced, `2` no scan to
assess, `1` only with `--fail-on gap` and a failing control. The `repair`
subcommands use their own codes: `0` completed (read the disposition), `1`
rejected, `2` usage, `3` blocked or prerequisite missing, `4` cancelled or a
budget stop ([repair contract reference](repair-contract.md#commands-and-exit-codes)).

---

## Related

- [Configuration & env vars](configuration.md)
- [Guides](../guides/) — every command shown in context
- [Data Flow Explorer guide](../guides/data-flow-explorer.md) — `explore`/`dataflow`/`governance`/`remediation`/`federate` in context
- [Runtime-Corroborated Security Twin](../guides/runtime-twin.md) — `runtime` in context
- [Source-to-artifact provenance](../guides/artifact-provenance.md) — `image`/`provenance`/`supply --vex` in context
- [Exploit proof](../guides/exploit-proof-fabric.md) — `proof`/`triage exploit --prove` in context
- [Rule compiler](../guides/rule-compiler.md) — `rules` in context
- [Fleet](../guides/fleet.md) — `fleet` in context
