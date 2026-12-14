# Code Boundaries

**Maturity:** Preview. See the [capability registry](../capabilities.yaml) and the [maturity model](../how-it-works/maturity-model.md).

**Goal:** see where sensitive data actually goes in your codebase — not just
"this line looks dangerous," but the real path from where a piece of data
enters your system to every place it ends up, with a protection verdict on
every hop.

**Prerequisites:** Node.js ≥ 24, and a local Chrome/Chromium install if you
want image exports (`png`/`pdf`/`svg`). Commands are shown as bare CLI
(`npx @clear-capabilities/agentic-security-scanner@latest …`); in Claude Code the
same thing is `/agentic-security:dataflow …` (there is no `/explore` slash
command — see [Browse it in your browser](#browse-it-in-your-browser)
below for why). If `npx` reports `command not found` or you're tempted to
run this with plain `node`, see [Quickstart: Troubleshooting](quickstart.md#troubleshooting).

---

## What this answers that a regular scan doesn't

A normal `scan` tells you "this line has a SQL injection" or "this function
logs a secret." Code Boundaries answers a different, architectural
question: **for a given piece of sensitive data — a credit card number, a
patient record, a password — where does it come from, everywhere it flows
to, and what protects it along the way?** That includes places a single-line
finding can't see: a field that's masked before one log call but raw before
another, a flow that crosses into an AI provider's API, a database write
with no encryption evidence, or an external call over plain HTTP.

It's built from the same scan you already run — nothing new to install, no
separate crawler.

---

## A worked example

Say a `card_number` field reaches `logger.info(...)` two different ways in
two different handlers — masked in one, raw in the other:

```js
// checkout-masked.js
function handleCheckout(req, logger) {
  const cardNumber = req.body.card_number;
  const maskedPan = maskCard(cardNumber);      // real transform on this path
  logger.info('processing payment', { pan: maskedPan });
}

// checkout-raw.js — same field, no transform on this path
function handleCheckout(req, logger) {
  const cardNumber = req.body.card_number;
  logger.info('processing payment', { pan: cardNumber });
}
```

(the same shape as this package's own AC-02 regression fixture pair,
`bench/data-lineage/fixtures/js-api-to-log-{masked,raw}/`.) A line-by-line
scanner sees one call, `logger.info(...)`, and has no way to say "this
field is safe on this path and unsafe on that one." Code Boundaries
tracks the *field*, not the line, so both paths land on the same sink
node (the graph's nodes are categories like "Application Logs," not
individual call sites), but each path keeps its own edge and its own
verdict:

```mermaid
flowchart LR
    Web(["🌐 Web App<br/>checkout form"]) -->|card_number| Pay["⚙️ Payments Service"]
    Pay -->|"✅ maskCard() → masked"| Logs["📄 Application Logs"]
    Pay -->|"❌ logged raw, no transform"| Logs

    linkStyle 1 stroke:#1e8449,stroke-width:3px
    linkStyle 2 stroke:#c0392b,stroke-width:3px
```

That's the whole idea in miniature: one **source** (where `card_number`
enters), one **sink** (where it ends up), and an edge per path with a real,
evidence-backed verdict — never a single "this call is dangerous" guess
averaged across both branches.

Zoom out from one field/one sink to a whole application and the same model
holds — every source, every sink, every hop between them, still graded
per-edge. This is the shipped reference topology (`payments-platform`, the
"flagship" fixture this package's own test suite is built against —
`scanner/src/lineage/fixtures/build-flagship-fixture.mjs`), reduced to its
data flows:

```mermaid
flowchart LR
    Web(["🌐 Web App<br/>(source)"])

    Web -->|card_number| Pay["⚙️ Payments Service"]
    Web -->|diagnosis| AI["🤖 AI Assistant"]
    Web -->|email| Events["⚙️ Events Service"]

    Pay -->|"✅ masked"| Logs["📄 Application Logs"]
    Pay -->|"❌ raw"| Logs
    Pay -->|"❓ at-rest unknown"| DB[("🗄️ PostgreSQL")]
    Pay -->|"❌ cleartext HTTP"| PayAPI{{"💳 Payment API"}}
    Pay -->|prompt context| AI

    AI -->|"❓ manual review required"| Model{{"🧠 Model Provider"}}
    AI -->|diagnosis| Vector[("📚 Vector Store")]

    Events -->|email| Analytics{{"📊 Analytics API"}}
    Web -->|"❓ dynamic destination"| Unknown{{"❔ Unresolved"}}

    linkStyle 3 stroke:#1e8449,stroke-width:3px
    linkStyle 4 stroke:#c0392b,stroke-width:3px
    linkStyle 5 stroke:#b7791f,stroke-width:2px,stroke-dasharray: 4 3
    linkStyle 6 stroke:#c0392b,stroke-width:3px
```

Reading it: **✅ green** is a real, evidenced protection (masking proven on
that path); **❌ red** is a real, evidenced gap (no TLS, no masking); **❓
amber/gray** is an honest "don't know" — no fabricated at-rest configuration
was found for PostgreSQL, and the AI/model-provider path is flagged for
manual review rather than silently marked either way. That honesty is the
point: a flow the scanner can't evidence never gets upgraded to "protected"
just because a sibling flow nearby is.

The four browser views described below are different lenses on this same
graph — the architecture view *is* this diagram (interactive, colored by
verdict); the trace/evidence view is what backs each ✅/❌/❓ when you click
an edge; the privacy lifecycle view groups the same nodes by data class
(PCI/PHI/PII) instead of by system; the inventory view lists every node
here, including `Unresolved Destination`, which nothing in this diagram's
prose even mentions reaching.

---

## Haskell and Nix field journeys

Haskell and Nix feed the same graph, with the same evidence grades. Captured from `examples/polyglot-privacy`
(`AGENTIC_SECURITY_LINEAGE_DEEP=1 scan`, then `dataflow export --format json`):

- A Haskell record parameter of an exported function (`Customer { email, socialSecurityNumber, ... }`) is a source labelled
  `hs:record-parameter`; its `email` field reaches an application log (`putStrLn`) and an external CRM call (`httpLBS`), and
  its `socialSecurityNumber` reaches the log. Each is a field-level edge with the field path on both ends.
- A Nix `config.customer.email` option interpolated into `environment.etc."crm-contact.conf".text` is a field-to-**store**
  flow: the destination is labelled `an /etc file (a store file)`, because everything rendered there is world-readable in the
  Nix store. A value wrapped in `builtins.hashString` or only compared is recorded as protected and makes no edge.
- Destinations the scanner cannot resolve (a computed URL) stay `unresolved`, and the coverage block lists which files were
  analysed per language and which sink sites are connected or not. Haskell and Nix have no measured taint-recall tier, so the
  coverage says `unknown` for them rather than borrowing another language's number.

What is claimed: a static path from a classified field to a destination in the source as written. What is not: that the
function is called with real personal data, or that a service is running. Configuration and script boundaries are part of the
graph; runtime ones are not.

## Build the graph

```bash
AGENTIC_SECURITY_LINEAGE_DEEP=1 npx @clear-capabilities/agentic-security-scanner@latest scan .
```

This is a normal scan with one extra environment variable. It writes a
signed `DataFlowGraph` artifact (`.agentic-security/lineage-graph.json`)
alongside your usual findings — every source (a request body, an env var, a
file read…), every sink (a log call, a database write, an external API
call…), and the field-level path between them, each edge carrying a real
transit/at-rest/handling protection verdict, never a guess. It's off by
default because building it costs real scan time; every command below
reads this artifact and never triggers a scan itself, so build it once,
then explore/export/diff as many times as you want.

---

## Browse it in your browser

```bash
npx @clear-capabilities/agentic-security-scanner@latest explore .
```

```text
agentic-security explore: serving /Users/you/your-project
  URL: http://127.0.0.1:53214/#token=3f9a1c...(64 hex chars)
  Open this URL in a browser — the page authenticates itself automatically.
  Server auto-stops after a period of inactivity, or Ctrl-C to stop now.
```

Open that URL and you get four linked views: an **architecture** view (the
graph itself — sources, sinks, and the flows between them, colored by
protection status), a **privacy lifecycle** view (which data classes —
PII/PHI/PCI/financial — go where), a **trace/evidence** view (click any
flow to see the exact hops and what evidence backs each protection
verdict), and an **inventory** view (every source and sink, including ones
nothing currently reaches — a scanner that only shows connected findings
can't tell you about a sink it found but never proved reachable; this one
does).

**Why there's no `/explore` slash command:** this is a real local HTTP
server, so it's deliberately CLI-only rather than something a chat
turn spins up — you start it, use it in your browser for as long as you
want, and stop it yourself (`Ctrl-C`, or it auto-stops after a period of
inactivity unless you pass `--keep-open`). It's **read-only and
loopback-only** — it serves the graph you already built, never accepts a
write, and only ever binds to `127.0.0.1`, so nothing outside your own
machine can reach it. The session token in the URL is how the page
authenticates to the server; it lives in the URL *fragment*
(`#token=...`), which browsers never send in an HTTP request — so it can
never end up in a server access log — yet the page's own JavaScript can
still read it once and attach it to every API call it makes.

`--port <n>` picks a specific port instead of a random one (useful for
scripting); `--keep-open` disables the idle auto-stop.

---

## Export it

Everything the browser view shows, you can also get as a file — for a PR
comment, a compliance packet, a slide, or a CI artifact. One command,
several formats:

```bash
npx @clear-capabilities/agentic-security-scanner@latest dataflow export . --format html --output report.html
```

| I want… | `--format` | Notes |
|---|---|---|
| A shareable, self-contained web page | `html` | Opens standalone in any browser — the same interactive views `explore` serves, no server needed. |
| A picture for a doc or slide | `png` | `--size 2x` for a hi-res version. Needs local Chrome. |
| A vector diagram | `svg` | Architecture view only. Needs local Chrome. |
| The raw graph, for your own tooling | `json` | Includes a tamper-evident digest. |
| One row per flow, for a spreadsheet | `csv` | |
| A DPIA (GDPR Art. 35) | `dpia` | Real flows, real protection verdicts — governance facts you haven't supplied are honestly marked `manual_required`, never guessed. |
| A RoPA (GDPR Art. 30 register) | `ropa` | One row per (flow × data class). |
| An executive risk narrative | `briefing` | `--audience board\|ciso\|privacy\|compliance\|regulator\|technical` changes the wording, never the underlying facts or ranking. |
| Who your data actually goes to | `recipients` | Third-party/cross-border recipient facts — code-inferred vs. operator-declared vs. genuinely unknown, each labeled as such. |
| How well each language is covered | `coverage` | Per-language file counts and a disclosed, dated recall estimate — never presented as the same kind of number. |

Every export is redacted by default (`--no-redact` to opt out, where the
format supports it) and can be scoped with `--filter <path.json>` to just
the part of the graph you care about. Full flag reference, every format's
exact support matrix, and worked examples: `/agentic-security:dataflow` →
[`commands/dataflow.md`](../../commands/dataflow.md).

### See every format, illustrated

Every image and excerpt below is real output — same shipped reference
topology as [A worked example](#a-worked-example) above (14 nodes, 15
edges, 8 flows), exported with the commands shown, nothing hand-edited.

**`html`** — a real, offline-viewable report opened directly in a browser
(no `explore` server running):

```bash
npx @clear-capabilities/agentic-security-scanner@latest dataflow export . --format html --output report.html
```

![Code Boundaries HTML export, opened standalone in a browser](../assets/dataflow-html-export.png)

**`png`** — the same Architecture view, rasterized. `--size standard`
(default) is 1680×945 (102 KB here); `--size 2x` is exactly double,
3360×1890 (220 KB here) — for a hi-res slide:

![Code Boundaries PNG export](../assets/dataflow-png-export.png)

**`svg`** — a real vector `<svg>` (`viewBox="0 0 1100 480"`, 12 KB here),
Architecture view only — `--view` on any other value is a no-op with a
printed warning for this format:

<img src="../assets/dataflow-svg-export.svg" alt="Code Boundaries SVG export" width="700">

**`json`** — the raw graph, opened in a browser's native JSON viewer.
Every export carries `digest`/`bodyDigest` (a hash over the graph body) so
a consumer can detect tampering without re-deriving the graph itself:

![Code Boundaries JSON export](../assets/dataflow-json-export.png)

**`csv`** — one row per flow, source/sink/verdict columns only (no
per-data-class governance columns — that's what `ropa` adds below).
`--no-redact`/`--filter` are both no-ops for this format, by design: a
flat flow table has no node/edge-id-scoped subset to narrow by:

![Code Boundaries CSV export, rendered as a table](../assets/dataflow-csv-export.png)

**`dpia`** — a real DPIA scaffold, one section per data class actually
found (PCI/PHI/PII here) with the real flows and protection verdicts
listed under each. Every governance field this fixture didn't supply
prints honestly as `manual_required` (or `undefined` where the fixture
never set the key at all) — never guessed, never silently dropped:

![Code Boundaries DPIA export](../assets/dataflow-dpia-export.png)

**`ropa`** — one row per (flow × data class); this fixture's 8 flows
produce 8 rows × 10 governance columns, and the real footer states the
count plainly: *"80 field(s) across 8 row(s) (8 flow(s)) require manual
input."* The table is wider than any one screenshot — governance columns
past `transfer` (`minimization`/`consent`/`access`/`deletion`) continue
off to the right, same as they would in a spreadsheet:

![Code Boundaries RoPA export](../assets/dataflow-ropa-export.png)

**`briefing`** — a 5-chapter narrative; `--audience board` caps Chapter 2
to its 7 most important observations and writes for a non-technical
reader, without changing any underlying fact. Notice it also discloses
what it *can't* score yet, by name, rather than silently omitting it —
this fixture's Chapter 1 states outright that `recipientJurisdiction` and
`changeRecency` are two ranking factors honestly unavailable in this
milestone:

![Code Boundaries executive briefing export](../assets/dataflow-briefing-export.png)

**`recipients`** — third-party/cross-border recipient facts, labeled
`code_inferred` vs. `declared` vs. absent. This particular fixture graph
declares no recipient profiles, so the real output says exactly that
instead of fabricating a row:

![Code Boundaries recipients export](../assets/dataflow-recipients-export.png)

A populated graph's table adds one row per real `graph.recipientProfiles[]`
entry — provider, service type, legal entity, processor role,
jurisdiction(s), DPA status, and confidence — sourced either from a real
technical-provider catalog match (a recognized SDK call or hostname, e.g.
`anthropic.com`/`openai.com`) or from an operator-declared
`.agentic-security/recipient-profiles.json` entry via `governance
propose-edit`, each labeled by which of the two it was.

**`coverage`** — real per-language file counts from *this* scan, alongside
a curated recall estimate that is never presented as the same kind of
number. This fixture graph didn't set a curated `tier` for its one
language, so the real table prints `undefined` there rather than
inventing one — a real scan's `tier` column reads `full`/`partial`/
`pattern-only`/`unknown`:

![Code Boundaries coverage export](../assets/dataflow-coverage-export.png)

---

## Beyond a snapshot: comparison, simulation, and blast radius

The graph isn't just a point-in-time picture. Once you've scanned more than
once, or want to reason about a change before making it:

- **`dataflow diff`** — compare two scans (by default, the two most recent)
  and see exactly what changed: a new flow, a field that lost its
  protection, a newly-introduced path into an AI provider. Pair it with
  `--drift-policy` to fail CI when a specific rule is violated (e.g. "PHI
  must never reach an AI provider without explicit handling").
- **`dataflow scenario apply`** — simulate a hypothetical fix ("what if we
  added TLS here?") against the real graph without touching your actual
  scan. Every simulated verdict is labeled `HYPOTHETICAL` with `assumed`
  evidence, so it can never be mistaken for something you've actually
  verified — and the real graph on disk is never modified.
- **`dataflow impact assess`** — given a compromised node, edge, flow, or
  data element, see everything reachable from it: which other flows,
  which recipients, which regulatory obligations are affected.
- **`dataflow observations import`** — layer real runtime telemetry (from
  your own observability stack) onto the static graph, so a flow the
  static analysis found gets marked `RUNTIME OBSERVED` when traffic
  actually confirms it — metadata-only, never a captured payload.
- **`federate declare`** — link a node in this repo's graph to a node in
  another, separately-scanned repo's graph, for tracing data flow across
  service boundaries. Each repo's graph stays its own separate artifact —
  never merged.

---

## Acting on what you find

Two more commands turn a finding in the graph into tracked, verifiable
work:

- **`governance propose-edit`** — declare or correct a recipient/governance
  fact (who a third party is, their processor role, jurisdiction…) through
  a reviewable preview → confirm → audit-logged write, never a silent
  hand-edit.
- **`remediation open`** — open a tracked remediation item against a real
  blast-radius assessment, with due dates and required evidence. Marking
  it "done" doesn't close it — only a clean rescan or an explicitly
  permitted manual attestation does, and a later regression reopens it
  automatically.

---

## Where to go deeper

- Full CLI reference for every command above: [`commands/dataflow.md`](../../commands/dataflow.md), [`commands/governance.md`](../../commands/governance.md), [`commands/remediation.md`](../../commands/remediation.md), [`commands/federate.md`](../../commands/federate.md).
- Environment variables (`AGENTIC_SECURITY_LINEAGE_DEEP` and friends): [Configuration reference](../reference/configuration.md).
- What's modeled, what isn't, and the coverage-tier disclosure for languages that aren't fully supported yet: `dataflow export --format coverage`.
