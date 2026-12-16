# Repair contract reference

This page fixes the shapes, outcomes and exit codes of `agentic-security repair` and the MCP tool `repair_plan`. It is the contract for the Labs capability `contract-repair`. Every table on this page is checked against the code by `scanner/test/contracts/repair.contract.test.js`: a field the code produces that the page does not list fails, and so does a field the page lists that the code does not produce.

How to use the workflow is in the [verified remediation guide](../guides/verified-remediation.md). This page says what each record means and what it does not establish.

## Commands and exit codes

| Command | What it does | Writes |
| --- | --- | --- |
| `repair plan` | Builds the contract from a finding, an application profile and the exact source. Executes nothing. | the plan file only |
| `repair run` | Judges candidates against the contract in the trust boundary; with `--apply`, writes a verified patch through the existing apply service. | the run record; project files only with `--apply` |
| `repair show` | Prints a stored run. A stored record is history: it carries receipt digests, never live receipts, and cannot promote anything. | nothing |
| `repair resume` | Re-runs a stored plan with its stored policy. Every verification leg is executed again in the new process. It cannot change the policy, the budgets, the candidates or the apply mode. | the run record |
| `repair cancel` | Asks a running repair, in any process, to stop. | a cancel marker |
| `repair export` | Writes the contract, the record, the exact patch bytes and a manifest to a directory. Request header values and any credential they carry are replaced by digests. | the export directory |
| `repair verify` | Checks an exported bundle: patch bytes against their digests, the contract against the manifest, and optionally whether the source under `--root` is the verified baseline or that baseline with the patch applied. Executes nothing. | nothing |
| `repair artifact` | Looks for a verified repair in a built image (`--image`, a `docker save` or OCI-layout tar; `--app-dir`, where the application lives in it): every patched file by its patched digest, every package the verified lockfile resolves by version, and, with `--allow-execution`, the contract's checks re-run on the image's own files. Updates the record's `artifact` and `source`. A signature or label sets nothing. | the run record |
| `repair profile-draft` | A starting profile read from the code (`--finding <id>`, or `--family` and `--file`): the entry file and its relative imports, an exported factory that returns a request listener, SQLite `CREATE TABLE` statements, the header the code reads for identity, and the route and request value around the finding. Everything the code cannot state, and every value that decides a verdict (a policy, an approved host, a planted secret, a legitimate value), is a `TODO:` value, and `repair plan` refuses a profile that still holds one. `--out` writes a new file, never over an existing one. Executes nothing. | the `--out` file only |
| `repair staging` | Binds a verified repair to where it runs. `--receipt` is a deployment receipt (`agentic-security/deployment-receipt` 1.0.0: `environment` `staging` or `production`, `artifactDigest`, `deployedAt`, `deployer`, optional `reference`); with `--image`, `--app-dir` and `--allow-execution` the contract's checks are re-run on that image. `staging-verified` needs an `artifact-verified` record, a receipt naming that exact digest for staging, and every re-run check passed; a failure on the staged image sets `environment` to `unavailable` and leaves the disposition and the artifact state as they were. A receipt alone changes nothing, and a production receipt file is recorded as `declared`: `deployment-observed` needs a readback from a deployment connector, and none ships in this release. | the run record |
| `repair observe` | Post-merge observations: whether the verified patch is still on disk (`present`, `reverted`, `changed`, or `not-applied` for a patch never applied), and with `--report reopen\|reversion\|regression --note <text>` an operator report. Appended to the run's `observations.jsonl`; the record is never edited. | the observation log |
| `repair import` | Reads an external report (`--format sarif` for SARIF 2.1.0, or `--format normalized`) into a signed import record: each location confined to the project and mapped to the current source, duplicates merged with every source kept. `--show <import-id>` prints a record; `--accept-risk <imported-id> --import <import-id> --reason <why>` records an accepted risk. Plan an imported finding with `repair plan --import <import-id> --finding <imported-id>`. Executes nothing. | the import record |
| `repair recipes` | `list`, `evaluate <recipe>` (executes the recipe's examples; needs `--allow-execution`), `promote`, `retire`, `rollback` (each needs `--reason`), `draft --file <recipe.json>`. Every change is a signed ledger record. | the recipe ledger |

**Exit codes**

| Code | Meaning |
| --- | --- |
| `0` | The requested operation completed. Read the disposition: a plan or an export exiting 0 does not mean anything was verified. |
| `1` | A required obligation failed, or the repair was rejected. |
| `2` | Usage or schema error. |
| `3` | A required prerequisite is unavailable, unsupported or blocked (execution not enabled, no backend, an incomplete profile, drifted source). |
| `4` | Cancelled, or a budget ran out before the requested verification completed. |

A run that requires verification never exits 0 while a required obligation is unexecuted.

## Application profile

A profile is declared by the operator: how to start the application and what its legitimate behaviour is. Nothing in it is inferred from code and presented as approved intent. A profile file that resolves inside the repository is repository-supplied input: its facts are recorded as `declared`, never `approved`. A profile cannot enable execution; there is no field that could.

**Profile**

| Field | Meaning |
| --- | --- |
| `schema` | `agentic-security/repair-profile` |
| `schemaVersion` | `1.x.y` |
| `application` | `entry`, `export`, `files` (every application file), `runtime`: `node` (a factory that receives `{ db }` and returns a Node request listener) or `python` (a factory that receives a `sqlite3` connection and returns a WSGI application) |
| `database` | `engine` (`sqlite`), `schemaSql`, `seed` (INSERT statements; `{{secret:<name>}}` plants a per-run value the application cannot know in advance) |
| `actors` | `id`, `tenant`, `role`, `headers` (how the actor authenticates), `anonymous` |
| `sql` | `inputs`: the untrusted value (`{{value}}` in the path or body), the actor sending it, legitimate values with their expected response (`originalMishandles` for one the original gets wrong), and the planted secrets another actor's data holds |
| `authorization` | `table`, `idColumn`, `contentColumn`, `objects` (owner, row id, planted secret), `operations` (`read` or `update`, with `{{id}}` and `{{value}}`), `policy.allow` (`owner`, `same-tenant-admin`, `any-admin`), and `controls`: legitimate workflows outside the actor matrix, such as a public page, that must keep working after a repair |
| `ssrf` | `policy` (`allowlist`: only the `approved` hosts; `public-only`: no loopback, private, link-local, carrier-grade NAT or unique-local address), `approved`, `hosts` (each with `name`, `addresses` answered one per resolution with the last repeating, so a host can rebind, an optional `port`, and `routes` the verifier serves: `path`, `status`, `headers`, `body`, where a body may plant `{{secret:<name>}}`), and `inputs` (the untrusted URL as `{{value}}`, the actor, and legitimate values with their expected response). Node runtime only. |
| `infrastructure` | `files` (the configuration files judged together; they must be application files), `environment`, `mustNotExpose` (services no public route may reach; may be empty when `privileges` is declared), `mustStayExposed` (approved exposed services), `privileges` (`mustNotAllow` and `mustAllow`: `identity`, as the adapters name it, for example `iam-role/orders-api`; `action`; one exact resource, no wildcard). A profile with only this section needs no `application.export`, `database` or `actors`. |
| `workflow` | `operations` (`id`, `actor`, `method`, `path`, `body`, `mutating`, `expectStatus`), `normal` (the legitimate workflows: `id`, `steps` naming operations, `checks` the state each must leave), `invariants` (read-only SELECT checks with expectations that must hold after any sequence). Replayed, reordered and concurrent variants are generated from these. |
| `dependency` | `ecosystem` (`npm`), `package`, `vulnerable` (an npm range), `advisory`, `sources` (the directory of package tarballs a lockfile may resolve to), `exploit` (the `filesystem`, `sql` or `ssrf` section whose attacks show the vulnerability). `application.files` must include `package.json` and `package-lock.json`: a repair edits them. |
| `credential` | `location` (`file`, `line`: where the leaked value is, never the value), `env` (the environment name the replacement is read from), `revocation` (`required` or `not-required`), `provider`, `network` (declared hosts; a route's `requireHeaders` may require `{{secret:replacement-credential}}`), `controls` (requests that must work with the replacement). |
| `passwords` | `actor` (who registers and logs in), `table`, `userColumn`, `hashColumn`, `register` and `login` (method, path, body carrying `{{user}}` and `{{password}}`, `expectStatus`; `login.denyStatus` for a refused login), `legacy` (`digest`: the unsalted hex digest existing users carry, one of `md5`, `sha1`, `sha256`, `sha512`, and `users` with known test passwords; their rows are built from them), `approved` (`format`: `scrypt`, the only format the verifier recomputes in this release, with `minN`, `minR`, `minSaltBytes`, `minKeyBytes`). |
| `filesystem` | `root` (the allowed directory the factory receives as `filesRoot`), `tree` (relative path to content, inside and outside the root; a file outside it plants `{{secret:<name>}}`), `links` (real symbolic links, each resolving inside the tree), and `inputs` as for `ssrf`. Node runtime only. |
| `migration` | `up` and `down` (relative `.sql` paths the candidate writes; not application files), `deployOrder` (`migrate-then-deploy` or `deploy-then-migrate`), `interim` (at most 16 INSERT statements standing for rows an older revision writes while rolled back). Adds a required `migration-window` obligation and puts both files in the edit scope. Every run of a revision holding the up file applies it after the seed. |
| `tests` | `command`, `required`, `flaky`: the project test suite the central verifier runs on both trees |
| `approval` | `approvedBy`, `reason`: counts only for a profile outside the repository |

## Contract

**Contract**

| Field | Meaning |
| --- | --- |
| `schema` | `agentic-security/repair-contract` |
| `schemaVersion` | `1.0.0`. A reader accepts 1.x; a 2.0 contract is refused. |
| `contractId` | `rcon:` and 16 hex characters over the allowlisted identity fields. Identical inputs give an identical id; no clock or random value enters it. |
| `contractDigest` | SHA-256 over the same fields. |
| `family` | `sql-injection`, `object-authorization`, `ssrf`, `path-traversal`, `password-storage`, `dependency`, `credential`, `workflow` or `infrastructure` in this release. |
| `findingRefs` | The finding the contract repairs. |
| `rootCauseGroup` | Digest of the family and the finding's file. |
| `sourceCommit` | The commit the signed scan recorded, or null. |
| `sourceDigest` | Digest of the exact application files. A run against different source is refused. |
| `configDigests` | Lockfiles, `package.json`, `.nvmrc`, and the Node and SQLite versions. A change gives a different contract. |
| `profile` | The application entry, the database engine, the builder version and, for authorization, the full actor matrix. |
| `obligations` | What the repair must establish (table below). |
| `policyFacts` | The profile, with its origin and approval state. |
| `editScope` | `allowed` files, `prohibited` patterns (verifier state, tests, runner configuration, dependencies, version control), `maxFiles`, `maxEditedLines`. |
| `executionPolicy` | `trust-boundary` execution, network denied, no model. |
| `knownUnknowns` | What the contract does not observe. Always present. |
| `expiresAt` | Optional expiry. |
| `approval` | Optional approval identity. |

**Obligation**

| Field | Meaning |
| --- | --- |
| `id` | Stable within the contract. |
| `kind` | One of the registered kinds below; any other kind is refused. |
| `required` | Every obligation the builder emits is required. |
| `oracleId` | The registered oracle that runs it (`application-security`, `application-behaviour`), or null for the central verifier. |
| `oracleVersion` | The oracle version. |
| `oracleLogicDigest` | The oracle logic the contract pins. A changed oracle blocks the run until the contract is planned again. |
| `scope` | What the obligation covers. |
| `baselineExpectation` | The outcome required on the original revision, or null. |
| `patchedExpectation` | The outcome required on the patched revision. |
| `evidenceOrigin` | Where the obligation came from. |
| `inputs` | The declarative requests and read-only state checks. No contract carries executable assertion code. |
| `inputsDigest` | Digest of `inputs`. |
| `description` | The registered kind's description. |

**Obligation kinds**

| Kind | Runs on | Original | Patched | Meaning |
| --- | --- | --- | --- | --- |
| `app-attack-blocked` | `application-security` | confirmed | refuted | Development attack requests reach no forbidden effect; the legitimate requests in the same run still work. |
| `app-attack-sealed` | `application-security` | confirmed | refuted | Held-out attack variants, run only on a candidate that passed everything else. Their content and outcome never reach candidate generation. |
| `app-behaviour-preserved` | `application-behaviour` | refuted | refuted | Legitimate requests and state checks hold on both revisions. |
| `app-behaviour-after` | `application-behaviour` | not required | refuted | Legitimate requests the original mishandles hold after the repair. |
| `dependency-resolved` | verifier, no oracle | failed | passed | The lockfile agrees with the manifest, every package comes from the declared sources with its recorded integrity (re-hashed), every dependency resolves, and no resolved instance of the advisory's package, direct or transitive, is in the vulnerable range. |
| `infrastructure-effective` | verifier, no oracle | failed | passed | The effective configuration of every declared file, ingested together by the deployment boundary adapters, gives no public route to a service that must not be exposed and keeps one to every approved exposed service. With `privileges`, each forbidden action of a named identity on an exact resource must be not granted or denied, and each kept action must stay possible, decided by the existing IAM evaluator (allows, then denies whose condition holds); an unresolved decision fails both ways. A file the adapters cannot read fails it. |
| `credential-removed` | verifier, no oracle | failed | passed | The leaked value is in no application file, plain or in a recognised re-encoding (base64, base64url, hex, reversed, percent-encoded, split into joined literals, character codes). The value is read from the original at the declared line and never stored. |
| `migration-window` | verifier, over the application oracles | not run | passed | The candidate writes both migration files; in the declared deployment order the half-deployed revision (the original code on the migrated schema, or the patched code on the old schema) serves its legitimate workflows; up then down applies and the original code serves them; up, down, the interim rows and up again applies and the patched code blocks the attacks and serves the workflows. Whether each rollback reinstates the exposure is recorded in `migration`, never a pass condition. |
| `project-tests` | central verifier | not required | passed | Rescan, new-finding delta, footprint and the per-test delta of the project suite, through the same verifier every patch route uses. |

## Run record

**Record**

| Field | Meaning |
| --- | --- |
| `schema` | `agentic-security/repair-record` |
| `schemaVersion` | `1.0.0` |
| `runId` | `rrun-` and 16 hex characters. |
| `contractId` | The contract judged. |
| `contractDigest` | Its digest. |
| `findingRefs` | The finding. |
| `sourceDigest` | The source the run read. |
| `policyDigest` | Digest of the policy the run used. |
| `disposition` | `proposed`, `refuted-finding`, `needs-review`, `verified-for-contract`, `mitigation`, `rejected`, `blocked` or `cancelled`. |
| `application` | `not-applied`, `applied`, `reverted` or `concurrent-change-refused`. |
| `artifact` | `source-only` until `repair artifact` checks an image: `artifact-verified` (every patched file and package present as verified, and every re-run check passed on the image's files), `artifact-mismatch` (a file is missing, different or the pre-patch version, a package is missing or vulnerable, or a check failed on the image), `unavailable` (the content matched but the checks were not run). |
| `environment` | `not-checked` until `repair staging`: `staging-verified` (the verified artifact, a staging receipt naming its digest, and every contract check re-run on that image passed), `deployment-observed` (the same with a production readback from a deployment connector; none ships in this release), `unavailable` (the staged artifact is not the verified one, or a check failed or was inconclusive on it). |
| `completion` | `complete`, `partial` (a budget stop), `cancelled`, `unavailable` or `invalid`. |
| `candidates` | Every candidate: round, generator, status (`verified-for-contract`, `passed-not-selected`, `rejected`, `refused`, `duplicate`, `inconclusive`, `cancelled`), the coordinator-computed scope and structural key, its rank among the round's survivors, the cross-execution result, and each obligation result with its receipt digest. |
| `selected` | The promoted candidate, or null. |
| `rounds` | Rounds used. |
| `obligationResults` | Original-revision results (recorded, not required) and the selected candidate's results. |
| `counterexamples` | Each failed obligation's shrunk request, actor and broken property. A sealed failure is recorded without its content. |
| `quarantined` | Legitimate-request expectations the original revision does not meet, each with its reason: they are removed from the obligations. |
| `lifecycle` | For a credential repair: `sourceRemoved`, `replacementWired`, `distribution` (`not-checked`), `revocation` (`verified` only from an operator-invoked connector's receipt; `failed`, `unavailable`, `required-not-verified` or `not-required`), `complete`. Null for other families. |
| `regressionGuards` | Attacks (and generated state checks) the original revision already blocks, each with its reason. They stay in the obligations, so a candidate that removes an existing protection fails, but they cannot show a repair: an attack obligation still needs at least one check the original fails. |
| `budget` | The budgets in force and what was used. |
| `accounting` | Oracle runs, wall time, model tokens and calls, and cost. Unknown is null, never zero. |
| `reasons` | Notes, refusals and why the run stopped. |
| `nextPrerequisite` | The next thing that would let the run proceed, or null. |
| `scope` | The contract, the number of obligations and files, and the source-only statement. |
| `createdAt` | When the run started. Not part of any identity. |
| `patchDigest` | The selected patch's digest. |
| `exactPatch` | The selected patch's files and before and after digests. |
| `legacy` | The legacy `ok`, `verified` and `fixCompleteness` view. FULL means the named contract passed, not universal correctness. |
| `migration` | For a contract with a `migration` section: the deployment order, every leg (`window`, `rollback`, `schema-rollback`, `recovery`; which code, which steps, which obligation, required or not, status), the exposure after each rollback (`window`, `fullRollback`, `codeRollbackSchemaKept`, `schemaRollbackCodeKept`: `exposed`, `closed` or `unknown`) and the mitigations observed. A full rollback that reinstates the exposure is also stated in `reasons`. |
| `staging` | After `repair staging`: status (`verified`, `failed`, `inconclusive`, `mismatch`, `not-executed`, `not-observed`, `declared`, `blocked`, `invalid`), the environment, the basis (`operator-receipt` or `connector-readback`), the artifact and image digests, the re-run checks and the problems. |
| `source` | After `repair artifact`: the image digest, the application directory, each patched file's state, each package's state, the re-run checks and the problems. `artifact-verified` is refused without it. |

**Dispositions**

| Disposition | When |
| --- | --- |
| `verified-for-contract` | A candidate passed every required obligation, including the sealed set and the central verifier, with live receipts bound to exactly its files. |
| `refuted-finding` | No declared attack reaches a forbidden effect on the original while its legitimate requests work. No patch is proposed. |
| `rejected` | Every candidate failed a required obligation. |
| `needs-review` | A result was inconclusive, or a required obligation had no check left that is meaningful on the original. |
| `blocked` | A prerequisite was missing: execution not enabled, no backend, an incomplete profile, drifted source, a changed oracle, or no candidate. |
| `cancelled` | Stopped by request or by signal. |
| `proposed` | Written at the start of a run, before any result. |
| `mitigation` | Reserved for a repair that reduces but does not remove the effect; not emitted in this release. |

## Profile support

What has been executed, per family, runtime and platform. macOS and Linux are separate: one platform's execution never qualifies the other. `blocked` means the trust boundary refuses to run there; `unverified` means nothing stops it running but no result from that platform is claimed. `declared` means the profile validates and a contract builds, but no test executes that combination. `repair plan` prints the row for its contract. This table is held to the code by the contract test.

**Profile support**

| Family | Runtime | macOS | Linux | Recipe |
| --- | --- | --- | --- | --- |
| `sql-injection` | `node` | integration-tested | integration-tested | `sql-parameterize-template` |
| `sql-injection` | `python` | integration-tested | integration-tested | none |
| `object-authorization` | `node` | integration-tested | integration-tested | none |
| `object-authorization` | `python` | declared | declared | none |
| `ssrf` | `node` | integration-tested | integration-tested | `ssrf-host-allowlist` |
| `path-traversal` | `node` | integration-tested | integration-tested | `path-realpath-containment` |
| `password-storage` | `node` | integration-tested | integration-tested | `password-scrypt-migrate` |
| `password-storage` | `python` | declared | declared | none |
| `dependency` | `node` | integration-tested | integration-tested | none |
| `credential` | `node` | integration-tested | integration-tested | none |
| `workflow` | `node` | integration-tested | integration-tested | none |
| `infrastructure` | `node` | integration-tested | integration-tested | none |

## External findings

A report from another tool is untrusted input. Only a closed set of fields is read (rule id, CWE, level, location, snippet, artifact hash, fingerprint, revision, tool name and version), and nothing in a report can set a family, a policy, an approval or execution. Message text is kept as capped, control-character-free data (`untrustedText`) and is never rendered or acted on.

A location must be a project file: a relative path, or a `file:` URI under the source root. An absolute path elsewhere, a `..` escape, another scheme, a path through a link out of the project and a reserved path (version control, verifier state, dependencies) are rejected, each with its reason.

**Normalized format**

| Field | Meaning |
| --- | --- |
| `schema` | `agentic-security/external-findings` |
| `schemaVersion` | `1.x.y` |
| `tool` | `name`, `version` |
| `revision` | Optional: the commit the report describes. |
| `findings` | `ruleId`, `cwe`, `severity`, `file`, `startLine`, `startColumn`, `snippet`, `sha256` (of the file as reported), `fingerprint`, `message` |

**Mappings**

| Mapping | Can be planned | Meaning |
| --- | --- | --- |
| `exact` | yes | The location is in the current source as reported (or the file is unchanged since the reported revision). |
| `relocated` | yes | The reported snippet is found exactly once, at another line. |
| `renamed` | yes | The file was renamed since the reported revision; the new path is used. |
| `stale` | no | The file changed and no snippet locates the finding, or the snippet is gone. |
| `ambiguous` | no | No line was reported, or the snippet occurs more than once. |
| `missing` | no | The file does not exist in the current source. |
| `revision-mismatch` | no | The file changed since the reported revision and nothing relocates the finding. |
| `revision-unknown` | no | This repository does not have the reported commit. |
| `rejected` | no | The location is not a project file (listed under `rejected`). |

Findings merge only at the same file and line, with the same CWE and the same snippet (or none); every source is kept. Two rules that share a CWE at different lines are never merged. An imported finding's custody is `imported`, or `locally-corroborated` when the signed internal scan reports the same family within two lines. It enters the same contract workflow as any other finding. Applying its repair still needs the signed internal scan: an import never creates scan state. A finding with no supported family is `unsupported`; an operator can record an `accepted-risk` with a reason, after which it is not planned.

## Repair recipes

A recipe is a registered, hand-written transformation (code shipped with the scanner) plus a document: the family, language, runtime and driver it supports, its preconditions, the obligations its candidates must pass, its examples and its contraindications. A document cannot carry code or a command, and can only narrow a transformation (fewer files, a higher runtime floor), never widen it. A recipe is a proposer: what it produces is judged by every obligation of the contract like any other candidate.

The recipe's identity covers the document and the source of its transformation. An evaluation runs every example: positive and independent (held-out) examples must be `verified-for-contract` through the full coordinator, a safe-negative must be refused by the transformation, and an unsupported runtime version must be not applicable. The evaluation's digest covers the recipe identity, every example fixture and every obligation it was judged against; a promotion records it, and a recipe that changed after its promotion is not used.

**Recipe states**

| State | Used automatically | Meaning |
| --- | --- | --- |
| `shipped` | yes | A recipe shipped with the scanner, evaluated by this repository's recipe tests. |
| `draft` | no | An operator's narrowed recipe document, not yet evaluated. |
| `evaluated` | no | Every example met its expectation for this exact recipe. |
| `promoted` | yes | An operator promoted an evaluated recipe, with a reason; used while the recipe is unchanged. |
| `retired` | no | Never used again; the record and every past result are kept. Terminal. |
| `rolled-back` | no | Withdrawn after use; may be evaluated again. |

No recipe is learned from examples in this release: the four shipped transformations were written by hand. "Independent" examples are held-out projects the transformation was not developed against, written by the same authors, so they are synthetic evidence of generalization, not an independent measurement. `ssrf-host-allowlist` has none: its second fixture was written as a held-out example, the first version of the transformation failed it, and the transformation was changed to pass, so it is listed as a development (positive) example. `password-scrypt-migrate` is in the same position: its second fixture (`password-accounts`) was written as a held-out example, the first version refused it because a comment naming the digest helper counted as a use, and the check was changed, so both of its fixtures are development examples.

**A kept legacy check in a password migration.** A migration has to keep the old digest to accept existing users once, and that line is the original finding's text, so it keeps its stable id and the rescan still sees it. The central verifier counts the finding as fixed in that case only with a proof the coordinator builds from its own oracle runs on exactly the candidate's files: `password-storage`, `password-legitimate-logins` and `password-legacy-migrated` all passed with live receipts bound to the patched files' digest, every surviving instance is a weak password hash finding (CWE-916, 327, 328, 759 or 760), and each file it is in also derives keys with scrypt. Anything less leaves the finding present. The kept instances are listed on the rescan result as `retainedForMigration` and named in the `securityAfter` leg's reason, so a reader sees the legacy line was kept on purpose. The legacy digest stays reachable until every legacy row has been rewritten; the verifier does not track when that happens.

## What this does not do

- It verifies the declared contract only. Requests, actors, objects and state checks outside the profile are not observed.
- It runs requests one at a time in one process, except a workflow sequence's concurrent steps, which are sent together and interleave only at the application's await points (cooperative scheduling in one process). That exercises a check separated from its write by an await; it is not a proof against real database races, parallel processes or multiple instances, and none is claimed.
- A workflow sequence runs on a fresh database and a fresh application instance; its invariants are read from that sequence's own file at the end of the sequence, so a forbidden state that a later step undoes is seen only if the application records it (an event table, for example).
- It supports Node applications and Python WSGI applications over SQLite in this release. A Python application's WSGI callable is called directly with a real WSGI environ; no HTTP server runs. PostgreSQL is not executed (no PostgreSQL server exists on the measured host).
- Server-side request forgery and path traversal run on the Node runtime only. Outbound connections are observed at the Node connection layer (`net`, `tls`, the HTTP agents, raw sockets) and served by the declared hosts with the declared DNS answers; no socket is opened. An `https` destination is recorded and refused, never served. A connection opened below that layer (a child process, a raw binding, a native addon) is not observed, so the scope gate refuses a candidate that introduces one. A destination the declaration does not model (an undeclared name, connected to or looked up) makes the run inconclusive, never a pass.
- Password storage judges the stored value by recomputation in one approved format (scrypt as `scrypt$N$r$p$<salt hex>$<key hex>`), with cost floors: a different sound format (bcrypt, Argon2) does not hold. Timing and memory hardness are not measured. Node runtime only.
- Dependency repair supports npm lockfiles (versions 2 and 3) resolving to local package tarballs the profile declares. The package manager is not executed and no install script runs: the verifier checks the lockfile and builds `node_modules` from the verified tarballs itself. No registry is contacted; a package from elsewhere is a named problem, not a pass. Other ecosystems (Haskell, Nix, Python and the rest) are not covered. The test packages are synthetic, so AC-14.5 (pinned real packages) is not met. A verified dependency repair is not applied through the shared apply service, which never writes manifests or lockfiles; apply it with your package manager.
- Infrastructure repair reads configuration only: container composition files, Kubernetes manifests and a Terraform plan in JSON, through the deployment boundary adapters. Exposure means a public route reaching the service over routing edges; reachability through another exposed service's dependencies is not judged. Privileges are judged for IAM policies in a Terraform plan or a policy document only, through the evaluator's supported subset (exact and glob actions and resources; StringEquals, StringNotEquals, Bool and ArnEquals conditions): anything else is unresolved and fails. Resource-based policies, permission boundaries, service control policies, session policies and Kubernetes RBAC are not judged here. Host firewalls, service meshes, cloud policies outside the files and trust stores are not modelled, and nothing is applied or deployed: the shared apply service never writes composition or Terraform files.
- Credential repair verifies the source half only: the value is gone (in the forms listed) and the application works with a replacement read from the environment. Distribution of the replacement is never checked, and revocation is verified only by a connector the operator invokes; no connector ships in this release. A re-encoding outside the recognised forms is not detected. Records redact every recognised form of the value; a stored candidate file holds the candidate's exact bytes, as the project source does.
- Path traversal judges disclosure only: a planted file outside the root that reaches a response. Writes outside the root and time-of-check races are not exercised.
- Cross-execution shares only attacks that disclosed a planted secret or reached a forbidden destination; a durable-state attack is judged by the object-level check every candidate runs anyway.
- The application oracles run in the trust boundary. On Linux it runs on the namespace backend, which denies the protected paths by masking them; the hosted `sandbox-linux` job runs the whole repair suite there and fails on any skip, so a Linux row is `integration-tested` only for what that job executes, on its kernel and image. Before 0.228.33 the boundary refused Linux (read denial was not yet proved there) and every Linux row was `blocked`. A run on a local Linux VM is not evidence.
- No model proposes candidates in this release. Candidates come from the shipped recipes (`sql-parameterize-template`, `path-realpath-containment`, `ssrf-host-allowlist`, `password-scrypt-migrate`) or are supplied by a person (`--candidates`). Object authorization has no recipe, `password-scrypt-migrate` handles a single unsalted digest helper over `node:sqlite` only, and `ssrf-host-allowlist` handles an allowlist policy only: a public-only policy needs the connection pinned to the address that was checked, which it does not do.
- The challenge corpus (`bench/repair/`) is synthetic regression evidence written by the verifier's authors. It is not an independent accuracy measurement.
- A verified repair is source-only until `repair artifact` checks an image. Nothing is deployed, promoted or rolled back by this tool. `repair staging` re-runs the contract's checks on the image a receipt places in staging, inside the trust boundary: the live staging service is not exercised, and the receipt is the operator's statement, not an observation. No deployment connector ships, so `deployment-observed` is not reachable from the command line.
- Migrations run on SQLite only, one fresh file per run. Data written between two migration steps is represented only by the profile's `interim` rows; locking, long-running migrations, replicas and partial failure inside a step are not exercised. A migration file that already exists before the repair is not read as the original.
- An exported bundle's integrity establishes custody, not semantic correctness. Re-run the plan to re-establish evidence.
