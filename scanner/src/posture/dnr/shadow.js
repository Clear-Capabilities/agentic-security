// Shadow mode for a blocking rule: may this detection be turned from "alert" into "block"?
//
// A detection that validates (validate.js) fires on the exploit's shape and not on a lookalike. That is enough to search logs
// with. It is not enough to block with: a rule that also fires on what real users send takes the product down for them. So
// before a rule is called promotable it runs detect-only over RECORDED LEGITIMATE traffic, through the same evaluator the hunt
// and the validation use (`huntLogs`, so matchers.js stays the one matcher), and a match there is a would-be false block.
//
//   PROMOTABLE  the detection validated, the traffic was read to the end and could be judged, at least `minRequests` legitimate
//               requests reached this route, and none matched. When attack traffic recorded from an independent tool was
//               supplied, the rule matched in it.
//   HELD        a legitimate request matched (listed, redacted), or the detection failed validation, or supplied attack
//               traffic passed the rule untouched.
//   UNPROVEN    nothing matched but the answer is not supportable: too few legitimate requests reached the route, or the logs
//               could not carry a negative (see the hunt's own caveats). Zero false blocks over zero requests proves nothing.
//
// A verdict is about the supplied recording only. Traffic that is not in it (another season, another client) is not covered,
// and the result says so. Nothing here enforces anything or changes a rendered rule: the record is the evidence an operator
// needs before changing a rule's action in whatever sits in front of the application.
import { huntLogs } from './hunt.js';
import { validateDetection } from './validate.js';

export const SHADOW_VERDICTS = Object.freeze(['PROMOTABLE', 'HELD', 'UNPROVEN']);
export const DEFAULT_MIN_REQUESTS = 20;
const MAX_MIN_REQUESTS = 1_000_000;

const STATEMENTS = {
  PROMOTABLE: (n) => `No legitimate request in the supplied recording would have been blocked (${n} reached this route). This covers the recording only: traffic it does not contain was not tested.`,
  HELD: () => 'This rule must stay detect-only. See the reasons; blocking with it would refuse legitimate requests or miss recorded attacks.',
  UNPROVEN: () => 'Nothing legitimate matched, but the recording cannot support promotion. This is not a pass: see the reasons.',
};

export async function shadowDetection({ ir, trafficPath, attackPath = null, minRequests = DEFAULT_MIN_REQUESTS, signal, limits } = {}) {
  const min = Number.isInteger(minRequests) && minRequests >= 1 && minRequests <= MAX_MIN_REQUESTS ? minRequests : DEFAULT_MIN_REQUESTS;
  const validation = validateDetection(ir);
  const legit = await huntLogs({ ir, logsPath: trafficPath, signal, limits });
  const attack = attackPath ? await huntLogs({ ir, logsPath: attackPath, signal, limits }) : null;
  const reached = legit.coverage?.target?.adjudicable ?? 0;
  const falseBlocks = legit.matches?.count ?? 0;
  const held = []; const unproven = [];
  if (validation.status !== 'VALIDATED') held.push(`the detection did not validate (${validation.status}${validation.reason ? `: ${validation.reason}` : ''})`);
  if (legit.verdict === 'OBSERVED') held.push(`${falseBlocks} legitimate request(s) would have been blocked`);
  if (attack && attack.verdict !== 'OBSERVED') held.push(attack.verdict === 'TELEMETRY_UNAVAILABLE' ? 'the attack recording held no readable request' : 'no request in the attack recording matched the rule');
  if (legit.verdict === 'TELEMETRY_UNAVAILABLE') unproven.push('the traffic recording held no readable request');
  if (legit.verdict === 'INCONCLUSIVE') unproven.push(...(legit.caveats || ['the recording could not support a negative answer']));
  if (legit.verdict !== 'TELEMETRY_UNAVAILABLE' && reached < min) unproven.push(`${reached} legitimate request(s) reached this route and could be judged; ${min} are required`);
  const verdict = held.length ? 'HELD' : unproven.length ? 'UNPROVEN' : 'PROMOTABLE';
  return {
    schema: 'agentic-security/shadow-result', version: 1, findingId: ir.findingId, detectionId: ir.id, detectionDigest: ir.digest, egress: 'none',
    verdict, action: verdict === 'PROMOTABLE' ? 'block' : 'detect', reasons: [...held, ...(held.length ? [] : unproven)],
    validation: { status: validation.status, cases: validation.cases.length, passed: validation.counts?.passed ?? 0 },
    legitimate: { source: legit.logs?.source ?? null, verdict: legit.verdict, lines: legit.logs?.lines ?? 0, parsed: legit.logs?.parsed ?? 0, reachedRoute: reached, required: min, falseBlocks, samples: legit.matches?.samples ?? [], window: legit.window ?? null },
    ...(attack ? { attack: { source: attack.logs?.source ?? null, verdict: attack.verdict, reachedRoute: attack.coverage?.target?.adjudicable ?? 0, matched: attack.matches?.count ?? 0 } } : { attack: null }),
    coversOnlyTheRecording: true, enforced: false,
    statement: STATEMENTS[verdict](reached),
  };
}
