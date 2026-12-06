# Labelling task: is each reported security finding real?

You are adjudicating findings that a static security scanner reported on a public open-source project. For each site, read the code and decide
whether the finding is a real weakness. You are measuring the scanner, so be strict and independent: the scanner is often wrong.

Input: a JSON file `{ set, project, sites: [{ index, file, line, vuln, cwe, description }] }`.
The project's source is at `bench/dag/dev-realcode/.cache/<project>/` and each `file` is relative to that directory.

## How to decide (from the behaviour of the code only)

- **TP**: a real weakness at that site. For injection-style findings: attacker-controlled data can reach the dangerous operation, across a real
  trust boundary, without effective neutralisation. For missing-protection findings (authentication, authorization, CSRF, rate limiting,
  configuration): the protection is really absent for that route or object, AND its absence matters in this application (for example CSRF
  matters only where the browser sends credentials automatically, such as cookie sessions; an API authenticated by a bearer token header is
  not exposed to it; an endpoint that is meant to be public, such as login or a health check, is not missing authentication).
- **FP**: not a vulnerability. The data is not attacker-controlled, it is neutralised, the protection exists elsewhere (middleware, a
  decorator, a base class, a router-level dependency, a framework default), the code is a test, a migration, a script, generated or
  client-only code where the weakness cannot apply, or the report misreads the code.
- **UNSURE**: only when you genuinely cannot decide after reading the surrounding code and how the route or function is wired. Use sparingly.

Rules:
- Read the flagged line, the enclosing function, and follow callers, decorators, middleware and framework configuration as far as needed.
  Check how the project applies protections globally before calling a protection missing.
- Comments, names and commit messages are not evidence. The scanner's description is a claim to test, not a fact.
- A theoretical weakness with no practical consequence in this code (for example a non-secret compared with `==`, or a hash used for a
  cache key) is FP.
- Do not modify anything in the repository. Do not run the project. Read-only investigation.

## Output

Write a JSON file at the output path you are given, exactly: `{ "batch": "<name>", "labels": [ { "index": <number>, "label": "TP"|"FP"|"UNSURE", "reason": "<one or two sentences naming the concrete code fact that decides it>" } ] }`
with one entry for every site in the input, same `index` values. Then reply with only the counts of TP, FP and UNSURE.
