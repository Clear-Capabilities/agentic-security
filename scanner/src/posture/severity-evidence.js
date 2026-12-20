// Two rules about severity that no single detector can apply, because both need to see a finding after every detector and
// annotator has had its say. They come from a field report in which 76 of 85 critical findings and 339 of 456 high ones were
// false or overstated, and every high or critical finding with a proof field was marked unproven.
//
// 1. WHERE THE CODE RUNS (`codeRoleOf`, `applyCodeRole`). A real pattern in a test, a fixture, a benchmark or a developer script
//    is not the same risk as in a service. The file's role is read from its path: production (the default), build or CI,
//    developer tooling, test or fixture, vendored. Severity is lowered one step for build and CI code and two for tooling, tests
//    and fixtures, and the finding says so. Nothing is dropped: a path is never a reason to dismiss a finding, only to rate it.
//    Not lowered: a dependency advisory (its file is a manifest or lock file, which describes what ships), a secret the
//    classifier holds to be real secret material (a live key is live wherever it was pasted), and a finding about a CI or
//    configuration file itself (a workflow rule already rates the workflow).
//
// 2. HIGH AND CRITICAL NEED EVIDENCE (`evidenceBasisOf`, `applyEvidenceCap`). A code finding may stay above medium only with one
//    of: a recorded path from an outside source to the sink, an outside source named in the reported expression itself, an
//    executed or feasible proof, or secret material. A match on a word or a call shape alone is capped at medium and labelled
//    "pattern match, not validated". Dependency advisories and configuration facts are evidence of their own kind and are left.
//
// Both keep `originalSeverity`, record what they did in `severityAdjustments`, and are idempotent.
const STEPS = ['info', 'low', 'medium', 'high', 'critical'];
const rank = (s) => Math.max(0, STEPS.indexOf(String(s || '').toLowerCase()));

const VENDORED = /(?:^|\/)(?:vendor|vendored|third[_-]?party|external|node_modules|bower_components|\.yarn)\//i;
const TEST = /(?:^|\/)(?:tests?|__tests__|spec|specs|e2e|integration[_-]?tests?|fixtures?|testdata|test[_-]?data|mocks?|__mocks__|fakes?|fake[_-]?data|stubs?|bench|benches|benchmarks?|\.storybook|stories|examples?|samples?|demo|seeds?)\//i;
const TEST_FILE = /(?:[._-](?:test|spec|stories|bench)\.[a-z0-9]+$|(?:^|\/)(?:test_[^/]+|[^/]+_test)\.[a-z0-9]+$|(?:Spec|Test|Tests)\.(?:hs|java|kt|scala|cs)$)/;
const TOOLING = /(?:^|\/)(?:scripts?|tools?|tooling|hack|dev|devtools?|dev[_-]?scripts?|experimental|sandbox|playground|util\/(?:scripts?|dev))\//i;
const BUILD_CI = /(?:^|\/)(?:\.github|\.circleci|\.gitlab|\.buildkite|ci|build[_-]?scripts?|\.husky)\//i;
// A file that IS configuration or pipeline definition: a rule about it already rates that context.
const CONFIG_FILE = /\.(?:ya?ml|json|toml|tf|hcl|nix|ini|conf|cfg|lock|sum|xml|gradle|properties)$|(?:^|\/)(?:Dockerfile|Jenkinsfile|Makefile|Gemfile|Pipfile)[^/]*$/i;

/** `{ role, why }` for a repository-relative path. Order matters: a test inside a vendored tree is vendored. */
export function codeRoleOf(file) {
  const f = String(file || '').replace(/\\/g, '/');
  if (!f) return { role: 'production', why: null };
  let m;
  if ((m = VENDORED.exec(f))) return { role: 'vendored', why: `path ${m[0].replace(/^\//, '')}` };
  if ((m = TEST.exec(f))) return { role: 'test-fixture', why: `path ${m[0].replace(/^\//, '')}` };
  if (TEST_FILE.test(f)) return { role: 'test-fixture', why: 'test file name' };
  if ((m = BUILD_CI.exec(f))) return { role: 'build-ci', why: `path ${m[0].replace(/^\//, '')}` };
  if ((m = TOOLING.exec(f))) return { role: 'tooling', why: `path ${m[0].replace(/^\//, '')}` };
  return { role: 'production', why: null };
}

const ROLE_STEPS = { 'build-ci': 1, tooling: 2, 'test-fixture': 2 };
const ROLE_WORDS = { 'build-ci': 'build or CI code', tooling: 'developer tooling', 'test-fixture': 'test, fixture or benchmark code', vendored: 'vendored third-party code', production: 'production code' };
const isDependency = (f) => f.kind === 'sca' || f.type === 'vulnerable_dep' || !!f.osvId || f.kind === 'license';
const isSecretMaterial = (f) => f.credentialRole === 'secret-material' && f.credentialStrength !== 'weak';
const note = (f, entry) => { (f.severityAdjustments ||= []).push(entry); };

/** Rule 1. Returns how many findings were lowered. Every finding gets `codeRole`. */
export function applyCodeRole(findings) {
  let lowered = 0;
  for (const f of findings || []) {
    if (!f || typeof f !== 'object' || typeof f.file !== 'string') continue;
    const { role, why } = codeRoleOf(f.file);
    f.codeRole = role;
    if ((f.severityAdjustments || []).some((a) => a.rule === 'code-role')) continue;
    const steps = ROLE_STEPS[role] || 0;
    if (!steps || isDependency(f) || isSecretMaterial(f) || CONFIG_FILE.test(f.file)) continue;
    const from = rank(f.severity); const to = Math.max(0, from - steps);
    if (to === from) continue;
    f.originalSeverity = f.originalSeverity || f.severity;
    f.severity = STEPS[to];
    f.severityNote = `lowered from ${STEPS[from]}: the file is ${ROLE_WORDS[role]} (${why})`;
    note(f, { rule: 'code-role', from: STEPS[from], to: STEPS[to], role, why });
    lowered++;
  }
  return lowered;
}

// An outside source named in the reported expression: the request, the command line, the environment of a server, a message.
const OUTSIDE_SOURCE = /\b(?:req(?:uest)?\s*\.\s*(?:query|params|body|headers|cookies|files|url|path|args|form|json|values|data|GET|POST)|request\.(?:get|args|form|json|values|data)|params\s*\[|ctx\.(?:query|request|params)|event\.(?:body|queryStringParameters|pathParameters|headers)|process\.argv|sys\.argv|ARGV|argv\[|getParameter\s*\(|\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)|input\s*\(|readline|stdin|location\.(?:search|hash|href)|document\.(?:cookie|URL|referrer)|window\.name|message\.data|postMessage)\b/;

// The weaknesses whose claim is "a value from outside reaches this operation": injection of every kind, path and URL control,
// deserialization, unsafe reflection, log and header injection. For these a match on the operation alone says nothing about
// whether anything outside reaches it, which is what the cap is for. A missing control (no ownership check, no CSRF token, an
// authorization clause that is always true, a weak cipher) is a statement about the code as written and needs no such path.
const FLOW_CLAIM_CWES = new Set([20, 22, 23, 36, 73, 74, 77, 78, 79, 80, 88, 89, 90, 91, 93, 94, 95, 96, 98, 113, 117, 134, 400, 434, 470, 501, 502, 601, 610, 611, 643, 776, 915, 917, 918, 943, 1236, 1321, 1333, 1336]);
const cweNumber = (f) => { const m = /(\d+)/.exec(String(f.cwe || '')); return m ? Number(m[1]) : null; };

/** Why a finding is believed, from what it carries. */
export function evidenceBasisOf(f) {
  if (!f || typeof f !== 'object') return 'pattern';
  if (isDependency(f)) return 'advisory';
  if (f.kind === 'secret' || f.credentialRole) return isSecretMaterial(f) || f.credentialRole === undefined ? 'secret-material' : 'pattern';
  if (f.kind && !['sast', 'logic'].includes(f.kind)) return 'configuration';
  // A statement about a route the framework registers (no sign-in on it, no rate limit) rests on the registration itself.
  if (f.route || f.endpoint || (f.method && f.path) || /\b(?:GET|POST|PUT|PATCH|DELETE)\s+\//.test(String(f.vuln || ''))) return 'route-declaration';
  if (typeof f.file === 'string' && CONFIG_FILE.test(f.file)) return 'configuration';
  // A language analyser's finding (Haskell, Nix) carries its own evidence record and a measured rule, not a line match.
  if (f.evidenceKind || f.producer || f.capability || /^(?:hs|nix|nixos)[-:]/i.test(String(f.rule || f.ruleId || ''))) return 'language-analysis';
  const proof = String(f.proof?.verdict || f.proofTier || '').toLowerCase();
  if (/proven|feasible|confirmed/.test(proof) && !/unproven|infeasible/.test(proof)) return 'proof';
  if (/TAINT|DATAFLOW|FLOW/i.test(String(f.parser || '')) || (f.source && f.sink) || (Array.isArray(f.chain) && f.chain.length > 1) || (Array.isArray(f.exampleFlows) && f.exampleFlows.length) || f.confirmation?.tier === 'taint-confirmed') return 'data-flow';
  if (OUTSIDE_SOURCE.test(`${f.snippet || ''}\n${f.code || ''}`)) return 'pattern-with-source';
  if (!FLOW_CLAIM_CWES.has(cweNumber(f))) return 'code-structure';
  return 'pattern';
}

/** Rule 2. Returns how many findings were capped. Every finding gets `evidenceBasis`. */
export function applyEvidenceCap(findings) {
  let capped = 0;
  for (const f of findings || []) {
    if (!f || typeof f !== 'object') continue;
    const basis = evidenceBasisOf(f);
    f.evidenceBasis = basis;
    if (basis !== 'pattern') continue;
    f.validation = 'pattern match, not validated';
    if (rank(f.severity) <= rank('medium')) continue;
    const from = f.severity;
    f.originalSeverity = f.originalSeverity || f.severity;
    f.severity = 'medium';
    f.severityCap = 'pattern-only';
    f.severityNote = f.severityNote || `capped at medium from ${from}: a pattern match with no recorded path from an outside source, no proof and no advisory`;
    note(f, { rule: 'evidence-cap', from, to: 'medium', basis });
    capped++;
  }
  return capped;
}
