// YAML-aware GitHub Actions analysis (PRD FR 06).
//
// A workflow field is read by WHERE it sits in the document: a `run:` script is shell text, an
// `env:` binding is data handed to the process, a `with:` map is an action's payload, a step's
// `name:` is a display label, and `permissions:` is a job property. Only the first is shell context.
//
//   * template injection: is an untrusted value substituted into executable
//     script text, passed as data through env, or later evaluated as code?
//   * who can supply a value: an event field written by an outsider (an issue title, a comment, a
//     pull request branch name) is untrusted. A `workflow_dispatch` or `workflow_call` input, and
//     an input of a composite action, is supplied by someone who can already run workflows in this
//     repository, so it is trusted, UNLESS a caller in the repository forwards an outsider's event
//     field into it (`forwardedInputs`); then it carries that field's origin to where it lands.
//   * OIDC: `id-token: write` is read from the PARSED permissions map (a
//     commented example is not a grant), and is reported as one informational note per workflow
//     ("trust policy not verifiable from the repository"), never as a proven missing restriction.
//     The cloud trust policy decides who may use the token; when it is kept in the repository,
//     `oidc-trust.js` judges it there.
//
// Pure: (file path, raw text) in, findings out. Returns null when the file is
// not parseable workflow YAML so the caller can fall back to the line rules.
// Nothing here executes workflow content.

import { load } from '../util/yaml.js';

// Event fields an outsider controls. Dispatch/reusable inputs are handled
// separately: their author's privilege is assessed, and a `choice` input with
// declared options is constrained.
const UNTRUSTED_EVENT = [
  /^github\.event\.(?:issue|pull_request|discussion)\.(?:title|body)$/,
  /^github\.event\.(?:comment|review|review_comment)\.body$/,
  /^github\.event\.pull_request\.head\.(?:ref|label|repo\.default_branch)$/,
  /^github\.event\.(?:head_commit|commits\.\*|commits\[\d+\])\.(?:message|author\.(?:name|email))$/,
  /^github\.event\.head_commit\.(?:message|author\.(?:name|email))$/,
  /^github\.event\.workflow_run\.(?:head_branch|head_commit\.message|display_title)$/,
  /^github\.head_ref$/,
];
const INPUT_EXPR = /^(?:github\.event\.inputs|inputs)\.([A-Za-z_][\w-]*)$/;
// Inputs an action evaluates as a script by the meaning of their name (the step's own `run`, an inline script).
const SCRIPT_INPUT_KEY = /^(?:script|inline[-_]?script|run)$/i;
export const OIDC_NOTE_VULN = 'Pipeline: OIDC id-token: write, cloud trust policy not verifiable from the repository';
const EXPR_RE = /\$\{\{\s*([^}]*?)\s*\}\}/g;

// Second interpretation of an env-carried value: the shell re-parses its content as code.
const EVAL_SINKS = (v) => [
  new RegExp(`\\beval\\b[^\\n;|&]*\\$\\{?${v}\\b`),
  new RegExp(`\\b(?:ba|z|da)?sh\\s+-c\\s+["']?[^\\n]*\\$\\{?${v}\\b`),
  new RegExp(`\\bsource\\s+<\\(\\s*echo\\s+[^)]*\\$\\{?${v}\\b`),
  new RegExp(`\\bInvoke-Expression\\b[^\\n]*\\$(?:env:)?${v}\\b`, 'i'),
  new RegExp(`\\biex\\b[^\\n]*\\$(?:env:)?${v}\\b`, 'i'),
  new RegExp(`\\bpwsh\\s+-(?:c|command)\\b[^\\n]*\\$(?:env:)?${v}\\b`, 'i'),
];

const AGENT_ACTION = /(?:^|\/)(?:claude-code|claude|codex|copilot|gemini|openhands|aider|swe-agent)[\w-]*(?:-action|-agent)?@/i;
const UNTRUSTED_TRIGGERS = ['issues', 'issue_comment', 'pull_request_target', 'pull_request_review', 'pull_request_review_comment', 'discussion', 'discussion_comment'];

function isUntrustedEvent(expr) { return UNTRUSTED_EVENT.some((re) => re.test(expr)); }

function untrustedIn(text, inputs, forwarded) {
  const out = [];
  if (typeof text !== 'string') return out;
  for (const m of text.matchAll(EXPR_RE)) {
    const expr = m[1].trim();
    if (isUntrustedEvent(expr)) { out.push({ expr, origin: expr, kind: 'event-field' }); continue; }
    const im = INPUT_EXPR.exec(expr);
    if (im) {
      // An input is trusted (its author can already run workflows here) unless a caller forwards an outsider's event field into it.
      const fw = forwarded && Object.hasOwn(forwarded, im[1]) ? forwarded[im[1]] : null;
      if (!fw) continue;
      const decl = inputs[im[1]];
      // A choice input with declared options is constrained to those literals.
      if (decl && decl.type === 'choice' && Array.isArray(decl.options) && decl.options.every((o) => /^[\w.\- ]*$/.test(String(o)))) continue;
      out.push({ expr, origin: fw.origin, kind: 'forwarded-input', input: im[1], via: fw.via });
    }
  }
  return out;
}

/** Every expression in `text` that carries an outsider's value: an untrusted event field, or an input already known to be forwarded one. */
function carriedOrigin(text, forwarded) {
  if (typeof text !== 'string') return null;
  for (const m of text.matchAll(EXPR_RE)) {
    const expr = m[1].trim();
    if (isUntrustedEvent(expr)) return expr;
    const im = INPUT_EXPR.exec(expr);
    if (im && forwarded && Object.hasOwn(forwarded, im[1])) return forwarded[im[1]].origin;
  }
  return null;
}

const normPath = (p) => String(p || '').replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');

function parseWorkflow(raw) {
  let doc;
  // js-yaml is quadratic on a long run of blank lines. A run that long carries no meaning, so collapse it for parsing only;
  // lines are located in `raw`, not in the collapsed text.
  try { doc = load(String(raw).replace(/(?:[ \t]*\r?\n){20,}/g, '\n')); } catch { return null; }
  return doc && typeof doc === 'object' ? doc : null;
}

/**
 * Which inputs of the repository's own reusable workflows and composite actions receive an outsider's event field from a
 * caller in the repository. `files` maps path to text. Returns `{ [calleePath]: { [inputName]: { origin, via } } }`.
 * A caller that forwards one of its OWN forwarded inputs passes the origin on (followed to a fixed point, four rounds).
 * A reusable workflow in another repository is not in scope and is not followed.
 */
export function forwardedInputs(files) {
  const docs = [];
  const names = new Set();
  for (const [fp, raw] of Object.entries(files || {})) {
    const p = normPath(fp);
    if (typeof raw !== 'string' || raw.length > 200_000 || !/\.ya?ml$/i.test(p)) continue;
    if (!/(?:^|\/)\.github\/|(?:^|\/)action\.ya?ml$/i.test(p)) continue;
    names.add(p);
    if (!/\buses\s*:\s*['"]?\.\//.test(raw)) continue;      // only a file that calls something local can forward
    const doc = parseWorkflow(raw);
    if (doc) docs.push({ p, doc });
  }
  const out = {};
  const mark = (callee, key, origin, via) => {
    if (!callee) return false;
    out[callee] = out[callee] || {};
    if (Object.hasOwn(out[callee], key)) return false;
    out[callee][key] = { origin, via };
    return true;
  };
  const calleeOf = (uses) => {
    const u = normPath(String(uses).split('@')[0]).replace(/\/$/, '');
    if (/\.ya?ml$/i.test(u)) return names.has(u) ? u : null;
    return [`${u}/action.yml`, `${u}/action.yaml`].find((c) => names.has(c)) || null;
  };
  for (let round = 0; round < 4; round++) {
    let changed = false;
    for (const { p, doc } of docs) {
      const own = out[p] || null;
      const calls = [];
      const composite = !doc.jobs && doc.runs && Array.isArray(doc.runs.steps);
      if (composite) calls.push(...doc.runs.steps);
      for (const job of Object.values(doc.jobs && typeof doc.jobs === 'object' ? doc.jobs : {})) {
        if (!job || typeof job !== 'object') continue;
        calls.push(job);
        if (Array.isArray(job.steps)) calls.push(...job.steps);
      }
      for (const c of calls) {
        if (!c || typeof c !== 'object' || typeof c.uses !== 'string' || !c.uses.startsWith('./') || !c.with || typeof c.with !== 'object') continue;
        const callee = calleeOf(c.uses);
        for (const [k, v] of Object.entries(c.with)) {
          const origin = carriedOrigin(String(v), own);
          if (origin && mark(callee, k, origin, p)) changed = true;
        }
      }
    }
    if (!changed) break;
  }
  return out;
}

function collectInputs(doc) {
  const on = doc.on ?? doc[true]; // YAML 1.1 reads a bare `on` key as boolean true
  const inputs = {};
  if (on && typeof on === 'object') {
    for (const ev of ['workflow_dispatch', 'workflow_call']) {
      const i = on[ev]?.inputs;
      if (i && typeof i === 'object') Object.assign(inputs, i);
    }
  }
  return { on, inputs };
}

function triggers(on) {
  if (typeof on === 'string') return [on];
  if (Array.isArray(on)) return on.map(String);
  if (on && typeof on === 'object') return Object.keys(on);
  return [];
}

/** The line of `key: <value>`: a value's own key, never another field (a step's display `name:`) that happens to repeat its text. */
function lineOfKey(raw, key, value) {
  const first = String(value).trim().split('\n')[0].slice(0, 40);
  const lines = raw.split('\n');
  const re = new RegExp(`^\\s*(?:-\\s*)?['"]?${String(key).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}['"]?\\s*:`);
  for (let i = 0; i < lines.length; i++) if (re.test(lines[i]) && lines[i].includes(first)) return i + 1;
  // block scalar: the key line, then the value's first line below it
  for (let i = 0; i < lines.length; i++) if (re.test(lines[i])) { for (let j = i + 1; j < lines.length && j < i + 4; j++) if (first && lines[j].includes(first)) return j + 1; }
  return lineOf(raw, first);
}

function lineOf(raw, needle, fromLine = 0) {
  const lines = raw.split('\n');
  for (let i = fromLine; i < lines.length; i++) if (lines[i].includes(needle)) return i + 1;
  for (let i = 0; i < fromLine && i < lines.length; i++) if (lines[i].includes(needle)) return i + 1;
  return 1;
}

function permissionsOf(p) {
  if (p === 'write-all') return { all: 'write' };
  return p && typeof p === 'object' ? p : {};
}

/** Remove shell comment lines so a commented example is not read as a sink. */
function stripShellComments(script, shell) {
  const hash = /^\s*#/;
  return String(script).split('\n').filter((l) => !hash.test(l)).join('\n');
}

/** A validation guard that exits before the value is used, e.g. [[ "$X" =~ ^[a-z]+$ ]] || exit 1. */
function validatedBeforeUse(script, v, useIdx) {
  const lines = script.split('\n');
  for (let i = 0; i < lines.length && i < useIdx; i++) {
    const l = lines[i];
    if (new RegExp(`\\$\\{?${v}\\b`).test(l) && /(?:=~|\bgrep\s+-[A-Za-z]*q|\bcase\b)/.test(l) && /(?:exit\s+\d|return\s+\d|\bthen\b[^\n]*exit|\|\|\s*exit)/.test(l)) return true;
    if (new RegExp(`\\$\\{?${v}\\b`).test(l) && /-notmatch|-match/.test(l) && /exit/i.test(l)) return true;
  }
  return false;
}

/**
 * `opts.forwarded`: this file's inputs that a caller in the repository fills with an outsider's event field
 * (`forwardedInputs(files)[path]`). `opts.only`: 'forwarded' returns just the findings those inputs cause, for the
 * project pass that runs after the per-file one.
 */
export function analyzeWorkflow(fp, raw, opts = {}) {
  const forwarded = opts.forwarded && typeof opts.forwarded === 'object' ? opts.forwarded : null;
  const doc = parseWorkflow(raw);
  if (!doc) return null;
  // A composite action (`runs.using: composite`) has steps but no jobs; its `inputs.*` come from whichever workflow calls it.
  const composite = !doc.jobs && doc.runs && doc.runs.using === 'composite' && Array.isArray(doc.runs.steps);
  if (!composite && typeof doc.jobs !== 'object') return null;
  const { on, inputs } = composite ? { on: {}, inputs: (doc.inputs && typeof doc.inputs === 'object') ? doc.inputs : {} } : collectInputs(doc);
  const trig = triggers(on);
  const wfPerm = permissionsOf(doc.permissions);
  const wfEnv = doc.env && typeof doc.env === 'object' ? doc.env : {};
  const findings = [];
  const seen = new Set();
  const push = (f) => { if (opts.only === 'forwarded' && f.inputOriginKind !== 'forwarded-input') return; if (!seen.has(f.id)) { seen.add(f.id); findings.push(f); } };
  const oidcJobs = [];

  const privilegedTrigger = trig.includes('pull_request_target') || trig.includes('workflow_run');
  const dispatch = trig.includes('workflow_dispatch') || trig.includes('workflow_call');

  const jobEntries = composite ? [['(composite action)', { steps: doc.runs.steps }]] : Object.entries(doc.jobs || {});
  for (const [jobId, job] of jobEntries) {
    if (!job || typeof job !== 'object') continue;
    const jobPerm = job.permissions !== undefined ? permissionsOf(job.permissions) : wfPerm;
    const jobEnv = { ...wfEnv, ...(job.env && typeof job.env === 'object' ? job.env : {}) };
    const writes = Object.entries(jobPerm).filter(([, v]) => v === 'write').map(([k]) => k);
    const steps = Array.isArray(job.steps) ? job.steps : [];

    if (jobPerm['id-token'] === 'write') oidcJobs.push({ jobId, writes });

    steps.forEach((step, idx) => {
      if (!step || typeof step !== 'object') return;
      const stepName = step.name || step.id || `step-${idx + 1}`;
      const stepEnv = { ...jobEnv, ...(step.env && typeof step.env === 'object' ? step.env : {}) };
      const shell = String(step.shell || job.defaults?.run?.shell || doc.defaults?.run?.shell || 'bash');

      // Untrusted code checked out under a privileged trigger.
      if (typeof step.uses === 'string' && /^actions\/checkout@/.test(step.uses) && privilegedTrigger) {
        const ref = step.with?.ref;
        if (typeof ref === 'string' && /github\.(?:event\.pull_request\.head\.(?:sha|ref)|head_ref)|workflow_run\.head_(?:sha|branch)/.test(ref)) {
          const line = lineOfKey(raw, 'ref', ref);
          push({
            id: `pipeline:${fp}:${line}:untrusted-checkout`, kind: 'iac', severity: 'high',
            vuln: 'Pipeline: pull_request_target checks out untrusted pull request code',
            cwe: 'CWE-829', stride: 'Tampering', file: fp, line, snippet: `ref: ${ref}`,
            fix: 'A privileged-trigger workflow runs with repository secrets. Do not check out and build the pull request head in it; use `pull_request`, or split the privileged step.',
            workflow: fp, job: jobId, step: stepName, disposition: 'needs-review',
            inputOrigin: ref, sensitiveOperation: 'checkout of attacker-controlled code', privilegeBoundary: `trigger ${trig.join(', ')}; permissions: ${writes.join(', ') || 'default'}`,
          });
        }
      }

      // An action's payload (`with:`). It is script text only where the action evaluates that input as a script: github-script's
      // `script`, or an input whose name says so (`script`, `inline-script`, `run`). Any other input is data handed to the
      // action: a notification body, a title, a path. An outsider's value in a data input stays an open question at info
      // (what the action does with it is not in the repository); a trusted input in one is not reported at all.
      if (typeof step.uses === 'string' && !step.uses.startsWith('./') && step.with && typeof step.with === 'object') {
        for (const [wk, wv] of Object.entries(step.with)) {
          for (const u of untrustedIn(String(wv), inputs, forwarded)) {
            const line = lineOfKey(raw, wk, wv);
            const githubScript = /^actions\/github-script@/.test(step.uses) && wk === 'script';
            const scriptInput = githubScript || SCRIPT_INPUT_KEY.test(wk);
            const origin = { workflow: fp, job: jobId, step: stepName, inputOrigin: u.origin, inputOriginKind: u.kind, ...(u.via ? { forwardedBy: u.via, forwardedInput: u.input } : {}) };
            const boundary = `trigger ${trig.join(', ') || 'composite action (caller decides)'}; permissions: ${writes.join(', ') || 'default'}${u.via ? `; input "${u.input}" is filled by ${u.via}` : ''}`;
            const snippet = `${wk}: ${String(wv).trim().split('\n')[0].slice(0, 80)}`;
            if (scriptInput) {
              push({
                id: `pipeline:${fp}:${line}:action-input:${jobId}:${idx}:${wk}:${u.expr}`, kind: 'iac',
                severity: githubScript ? 'critical' : 'high',
                vuln: githubScript ? 'Pipeline: untrusted github.event input interpolated into github-script source' : 'Pipeline: untrusted github.event input interpolated into a script input of an action',
                cwe: githubScript ? 'CWE-94' : 'CWE-78', stride: 'Tampering', file: fp, line, snippet,
                fix: 'Pass the value through `env:` and read it as data (process.env.NAME, "$NAME"); never substitute it into the script text.',
                ...origin, sensitiveOperation: githubScript ? 'JavaScript executed by github-script' : `script input "${wk}" of ${step.uses}`,
                privilegeBoundary: boundary, disposition: 'detected',
              });
            } else {
              push({
                id: `pipeline:${fp}:${line}:action-input:${jobId}:${idx}:${wk}:${u.expr}`, kind: 'iac', severity: 'info',
                vuln: 'Pipeline: untrusted event field passed as data to an action input',
                cwe: 'CWE-20', stride: 'Tampering', file: fp, line, snippet,
                fix: 'This is an action payload, not shell text. Confirm the action treats this input as data (it does not evaluate it or build a command or URL from it) and pin the action to a commit.',
                ...origin, sensitiveOperation: `input "${wk}" of ${step.uses}`,
                privilegeBoundary: boundary, disposition: 'needs-review', undetermined: true,
                missingEvidence: [`source and handling of ${step.uses.split('@')[0]}`],
              });
            }
          }
        }
      }

      // Artifacts produced by an untrusted run are attacker-controlled data once a privileged workflow_run consumes them.
      if (typeof step.uses === 'string' && /^actions\/download-artifact@/.test(step.uses) && trig.includes('workflow_run')) {
        const line = lineOf(raw, 'download-artifact');
        push({
          id: `pipeline:${fp}:${line}:artifact:${jobId}:${idx}`, kind: 'iac', severity: writes.length ? 'medium' : 'low',
          vuln: 'Pipeline: workflow_run consumes an artifact built by the triggering run',
          cwe: 'CWE-829', stride: 'Tampering', file: fp, line, snippet: step.uses,
          fix: 'Treat artifact content as untrusted data: validate it before use and never execute or source it in a job with write permissions or secrets.',
          workflow: fp, job: jobId, step: stepName, inputOrigin: 'artifact from the triggering workflow run', inputOriginKind: 'artifact',
          sensitiveOperation: 'use of artifact contents in a privileged workflow', privilegeBoundary: `trigger workflow_run; permissions: ${writes.join(', ') || 'default'}`,
          disposition: 'needs-review', missingEvidence: ['whether the triggering run can be started from a fork', 'how the artifact contents are used after download'],
        });
      }

      // Agent scenario: model-driven action with write authority and attacker-supplied prompt content.
      if (typeof step.uses === 'string' && AGENT_ACTION.test(step.uses) && writes.length && trig.some((t) => UNTRUSTED_TRIGGERS.includes(t))) {
        const line = lineOf(raw, step.uses.slice(0, 30));
        push({
          id: `pipeline:${fp}:${line}:agent:${jobId}:${idx}`, kind: 'iac', severity: 'medium',
          vuln: 'Pipeline: AI agent with write permissions runs on attacker-supplied content',
          cwe: 'CWE-77', stride: 'Elevation of privilege', file: fp, line, snippet: step.uses,
          fix: 'Restrict the agent to read-only permissions, require an approval before it can write, or run it only for trusted authors. Prompt content from issues, comments and pull requests is untrusted.',
          workflow: fp, job: jobId, step: stepName, inputOrigin: `event content from ${trig.filter((t) => UNTRUSTED_TRIGGERS.includes(t)).join(', ')}`, inputOriginKind: 'agent-prompt',
          sensitiveOperation: `agent actions with ${writes.join(', ')} write authority`, privilegeBoundary: `permissions: ${writes.join(', ')}`,
          disposition: 'needs-review', missingEvidence: ['which authors can trigger the workflow', 'whether the agent has an approval step or tool restrictions'],
        });
      }

      if (typeof step.run !== 'string') return;
      const script = stripShellComments(step.run, shell);

      // 1. Untrusted expression substituted directly into the script text.
      for (const u of untrustedIn(script, inputs, forwarded)) {
        const line = lineOf(raw, '${{', lineOfKey(raw, 'run', step.run) - 1);
        const privileged = privilegedTrigger || writes.length > 0 || Object.keys(job.secrets || {}).length > 0 || /secrets\./.test(JSON.stringify(step));
        push({
          id: `pipeline:${fp}:${line}:script:${jobId}:${idx}:${u.expr}`, kind: 'iac',
          severity: 'critical',
          vuln: 'Pipeline: untrusted github.event input interpolated into shell context',
          cwe: 'CWE-78', stride: 'Tampering', file: fp, line, snippet: `\${{ ${u.expr} }}`,
          fix: 'Pass the value through an environment variable and reference it as data ("$VAR" / $env:VAR); never substitute it into script text.',
          workflow: fp, job: jobId, step: stepName, inputOrigin: u.origin,
          inputOriginKind: u.kind, sensitiveOperation: `shell script (${shell})`,
          privilegeBoundary: `trigger ${trig.join(', ') || 'composite action (caller decides)'}; ${privileged ? 'job has write permissions or secrets' : 'job is read-only'}${u.via ? `; input "${u.input}" is filled by ${u.via}` : ''}`,
          disposition: 'detected',
          ...(u.via ? { forwardedBy: u.via, forwardedInput: u.input } : {}),
        });
      }

      // 2. env-carried untrusted value, then re-interpreted as code.
      for (const [name, val] of Object.entries(stepEnv)) {
        const us = untrustedIn(String(val), inputs, forwarded);
        if (!us.length || !/^[A-Za-z_]\w*$/.test(name)) continue;
        const sinks = EVAL_SINKS(name);
        const hit = sinks.map((re) => re.exec(script)).find(Boolean);
        if (!hit) continue;
        const useIdx = script.slice(0, hit.index).split('\n').length - 1;
        const guarded = validatedBeforeUse(script, name, useIdx);
        const line = lineOf(raw, hit[0].trim().slice(0, 30));
        push({
          id: `pipeline:${fp}:${line}:env-eval:${jobId}:${idx}:${name}`, kind: 'iac',
          severity: guarded ? 'low' : 'critical',
          vuln: 'Pipeline: untrusted github.event input interpolated into shell context (env value later evaluated as code)',
          cwe: 'CWE-78', stride: 'Tampering', file: fp, line, snippet: hit[0].trim(),
          fix: `Env placement is not a sanitizer: \$${name} is parsed as code by this command. Treat it as data only (fixed command, argument array), or validate it against an allow-list first.`,
          workflow: fp, job: jobId, step: stepName, inputOrigin: us[0].origin, inputOriginKind: us[0].kind,
          ...(us[0].via ? { forwardedBy: us[0].via, forwardedInput: us[0].input } : {}),
          sensitiveOperation: `second interpretation of $${name} (${shell})`,
          privilegeBoundary: `trigger ${trig.join(', ')}; permissions: ${writes.join(', ') || 'default'}`,
          disposition: guarded ? 'needs-review' : 'detected',
          guards: guarded ? [`validation of $${name} before use`] : [],
        });
      }
    });
  }
  void dispatch;
  // One note per workflow, naming every job that can mint a token. The permission alone shows no defect: who may USE the token
  // is decided by the cloud trust policy, which is not in a workflow file, and the audience is fixed by the action that asks
  // for the token. `oidc-trust.js` folds the notes of a repository into one and judges a trust policy the repository keeps.
  if (oidcJobs.length) {
    const line = lineOf(raw, 'id-token');
    push({
      id: `pipeline:${fp}:${line}:oidc`, kind: 'iac', severity: 'info',
      vuln: OIDC_NOTE_VULN,
      cwe: 'CWE-1188', stride: 'Elevation of privilege', file: fp, line, snippet: 'id-token: write',
      fix: 'Confirm the cloud-side trust policy requires this repository and a restricted subject (branch or environment). If no step requests a token, remove the permission.',
      workflow: fp, job: oidcJobs[0].jobId, jobs: oidcJobs.map((j) => j.jobId), step: null, disposition: 'needs-review', undetermined: true,
      workflows: [fp],
      missingEvidence: ['cloud trust policy (subject condition)', 'whether any action in these jobs requests an OIDC token'],
      sensitiveOperation: 'OIDC token minting', privilegeBoundary: `job permissions: ${[...new Set(oidcJobs.flatMap((j) => j.writes))].join(', ') || 'none'}`,
    });
  }
  return findings;
}

const UNDETERMINED_CLAIM = /\b(?:could not (?:be )?(?:determined?|resolved?|verif(?:y|ied)|inspect(?:ed)?)|not verifiable|cannot (?:be )?(?:determined?|verif(?:y|ied)|inspect(?:ed)?)|unable to (?:determine|verify))\b/i;
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

/**
 * A finding whose own claim is that something could not be determined is a question for a person, not evidence of a defect:
 * it is capped at `info` (the severity it had is kept in `originalSeverity`). A detector says so with `undetermined: true`;
 * a title that says so in words is treated the same. Evidence found later lifts the cap by clearing the flag
 * (`oidc-trust.js` reports a trust policy kept in the repository as its own finding instead).
 */
export function capUndetermined(findings) {
  let capped = 0;
  for (const f of findings || []) {
    if (!f || typeof f !== 'object') continue;
    const says = f.undetermined === true || UNDETERMINED_CLAIM.test(String(f.vuln || ''));
    if (!says) continue;
    if ((SEV_RANK[f.severity] ?? 0) > 0) { f.originalSeverity = f.originalSeverity || f.severity; f.severity = 'info'; f.severityCap = 'undetermined'; capped++; }
    f.undetermined = true;
  }
  return capped;
}
