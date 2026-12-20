// OIDC trust policy evidence found in the repository itself (PRD FR 06).
//
// A repository can only show the cloud trust policy when that policy is kept in it (Terraform, CloudFormation, a JSON policy). Absence
// from the repository is not absence from the cloud account, so `absent` stays needs-review. Classification is of the `sub` (subject)
// condition for the GitHub OIDC issuer:
//   restrictive  every subject pins an exact repository and a ref or environment, with no wildcard beyond the ref part
//   permissive   a wildcard repository or owner, or a trust statement for the issuer with no subject condition at all
//   mismatched   no subject pins this repository (`ownRepository`, when it is known); a policy that trusts this repository and
//                others as well is not a mismatch, since one role is often shared by several repositories
//   absent       no policy for the GitHub issuer exists in the scanned files
//   undetermined a policy has a subject condition whose value could not be read (a variable, a generated document)
//
// What a workflow shows (`id-token: write`) is one informational note per repository, listing the workflows that can mint a
// token: the permission is not a defect, and the condition that matters is not in a workflow file. A finding above info is
// made only from a trust policy file the repository keeps: one that names the GitHub issuer with no subject condition, or
// with a subject that admits any repository (`scanOidcTrustPolicy`, one finding per policy file, at the policy).

import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { hardenGitArgs, hardenGitEnv } from '../util/git-hardening.js';

const ISSUER = /token\.actions\.githubusercontent\.com/;
const SUB_RE = /token\.actions\.githubusercontent\.com(?::|"\s*:\s*\{?\s*")?\s*sub["']?\s*[:=]?\s*[\[\{]?\s*["']([^"'\]\}]+)["']/gi;
const SUB_LOOSE = /["']?(?:token\.actions\.githubusercontent\.com:)?sub["']?\s*[:=]\s*\[?\s*["'](repo:[^"']+)["']/gi;
// A subject value written apart from its key (a Terraform policy document: `variable = "...:sub"`, then `values = ["repo:..."]`).
const SUB_VALUE = /["'](repo:[^"'\s]+)["']/g;
const SUB_KEY = /token\.actions\.githubusercontent\.com:sub\b|["']sub["']\s*[:=]/i;
const POLICY_FILE = /\.(?:tf|json|ya?ml|template|hcl)$/i;
const WORKFLOW_FILE = /(?:^|\/)\.github\/(?:workflows|actions)\/|(?:^|\/)action\.ya?ml$/i;
// What makes a file a TRUST policy for the issuer, and not a mention of it: a federated principal, the web-identity action,
// a role's assume policy, or a condition on the token's subject. A workflow that verifies a signature against the issuer, or
// a file that only registers the identity provider, is none of these.
const TRUST_SHAPE = /\bFederated\b|AssumeRoleWithWebIdentity|assume_role_policy|token\.actions\.githubusercontent\.com:(?:sub|aud)\b/;
const WILD_SUBJECT = (subject) => /^\*$|^repo:\*|^repo:[^/:*]+\/\*(?::|$)|:\*$/.test(subject) && !/^repo:[^/:*]+\/[^/:*]+:(?:ref|environment|pull_request)/.test(subject);

function policyOf(file, text) {
  const p = String(file).replace(/\\/g, '/');
  if (typeof text !== 'string' || !POLICY_FILE.test(p) || WORKFLOW_FILE.test(p)) return null;
  if (!ISSUER.test(text) || !TRUST_SHAPE.test(text)) return null;
  const subs = new Set();
  for (const re of [SUB_RE, SUB_LOOSE]) { re.lastIndex = 0; let m; while ((m = re.exec(text))) subs.add(m[1]); }
  const hasKey = SUB_KEY.test(text);
  if (hasKey) { SUB_VALUE.lastIndex = 0; let m; while ((m = SUB_VALUE.exec(text))) subs.add(m[1]); }
  return { file, subjects: [...subs], subjectCondition: hasKey || subs.size > 0 };
}

/**
 * Per-file: a trust policy for the GitHub OIDC issuer that the repository keeps and that does not restrict who may use it.
 * One finding per policy file, at the line that names the issuer. Silent on a policy whose subject pins a repository, and on
 * one whose subject value cannot be read (nothing is shown either way).
 */
export function scanOidcTrustPolicy(fp, raw) {
  const pol = policyOf(fp, raw);
  if (!pol) return [];
  const wild = pol.subjects.find(WILD_SUBJECT);
  if (pol.subjectCondition && !wild) return [];
  const idx = raw.search(ISSUER);
  const line = raw.slice(0, idx).split('\n').length;
  const lines = raw.split('\n');
  return [{
    id: `pipeline:${fp}:${line}:oidc-trust-policy`, kind: 'iac', severity: 'high',
    vuln: wild ? 'IaC: GitHub OIDC trust policy subject admits any repository or ref' : 'IaC: GitHub OIDC trust policy has no subject condition',
    cwe: 'CWE-284', stride: 'Elevation of privilege', file: fp, line, snippet: (lines[line - 1] || '').trim().slice(0, 160),
    fix: 'Add a condition on the token subject that pins this repository and a branch or environment, for example StringEquals "token.actions.githubusercontent.com:sub" = "repo:<owner>/<repository>:environment:<name>". Without it, a workflow in any repository can assume the role.',
    disposition: 'detected', sensitiveOperation: 'role assumption with a workflow OIDC token',
    oidcTrust: { status: 'permissive', ...(wild ? { evidence: { file: fp, subject: wild } } : {}), note: wild ? `subject "${wild}" admits more than one repository or any ref` : 'the trust statement names the GitHub OIDC issuer and has no subject condition' },
  }];
}

export function classifyOidcTrust(files, { ownRepository = null } = {}) {
  const policies = [];
  for (const [file, text] of Object.entries(files || {})) {
    const pol = policyOf(file, text);
    if (pol) policies.push(pol);
  }
  if (!policies.length) return { status: 'absent', policies: [], note: 'no trust policy for the GitHub OIDC issuer in the scanned files; the cloud account may still have one' };
  const subjects = policies.flatMap((p) => p.subjects.map((s) => ({ file: p.file, subject: s })));
  const open = policies.find((p) => !p.subjectCondition);
  if (open) return { status: 'permissive', policies, evidence: { file: open.file }, note: 'a trust statement names the GitHub OIDC issuer but no subject condition was found' };
  if (!subjects.length) return { status: 'undetermined', policies, note: 'a trust policy has a subject condition whose value could not be read from the repository' };
  const bad = subjects.find(({ subject }) => WILD_SUBJECT(subject));
  if (bad) return { status: 'permissive', policies, evidence: bad, note: `subject "${bad.subject}" admits more than one repository or any ref` };
  if (ownRepository) {
    const repoOf = (subject) => { const m = /^repo:([^/:*]+\/[^/:*]+)/.exec(subject); return m ? m[1].toLowerCase() : null; };
    const mine = subjects.some(({ subject }) => repoOf(subject) === ownRepository.toLowerCase());
    if (!mine) {
      const other = subjects.find(({ subject }) => repoOf(subject));
      return { status: 'mismatched', policies, evidence: other || subjects[0], note: `no subject pins ${ownRepository}; the policy in the repository is not the one this workflow's token is checked against` };
    }
  }
  return { status: 'restrictive', policies, note: 'every subject pins one repository and a ref or environment' };
}

const isOidcNote = (f) => !!f && /^Pipeline: OIDC id-token: write/.test(String(f.vuln || ''));

/**
 * Fold the per-workflow OIDC notes into ONE note for the repository, in place: the first note (by file, then line) stays and
 * lists every workflow and job that can mint a token; the others leave the array. Returns the note, or null.
 */
export function mergeOidcNotes(findings) {
  if (!Array.isArray(findings)) return null;
  const notes = findings.filter(isOidcNote).sort((a, b) => String(a.file).localeCompare(String(b.file)) || (a.line || 0) - (b.line || 0));
  if (!notes.length) return null;
  const keep = notes[0];
  const locations = [];
  for (const nf of notes) for (const l of (nf.locations && nf.locations.length ? nf.locations : [{ file: nf.file, line: nf.line, jobs: nf.jobs || (nf.job ? [nf.job] : []) }])) {
    if (!locations.some((x) => x.file === l.file && x.line === l.line)) locations.push(l);
  }
  keep.locations = locations;
  keep.workflows = [...new Set(locations.map((l) => l.file))].sort();
  keep.workflowCount = keep.workflows.length;
  keep.description = `${keep.workflowCount} workflow${keep.workflowCount === 1 ? '' : 's'} can mint an OIDC token (id-token: write): ${keep.workflows.join(', ')}. The permission is not a defect. Who may use the token is decided by the cloud trust policy, which a workflow file does not show.`;
  if (notes.length > 1) {
    const drop = new Set(notes.slice(1));
    for (let i = findings.length - 1; i >= 0; i--) if (drop.has(findings[i])) findings.splice(i, 1);
  }
  return keep;
}

/**
 * One note per repository, annotated with what the repository shows about the trust policy. The note is a question, never
 * above info, and repository evidence never closes it; a permissive policy kept in the repository is its own finding at the
 * policy file (`scanOidcTrustPolicy`), which is where the defect and the fix are.
 */
export function applyOidcTrust(findings, files, opts = {}) {
  const c = classifyOidcTrust(files, opts);
  const note = mergeOidcNotes(findings);
  if (note) {
    note.oidcTrust = { status: c.status, note: c.note, ...(c.evidence ? { evidence: c.evidence } : {}), ownRepository: opts.ownRepository || null, ownRepositoryBasis: opts.ownRepositoryBasis || (opts.ownRepository ? 'supplied' : 'unknown: the mismatched check was not made') };
    if (note.severity !== 'info') { note.originalSeverity = note.originalSeverity || note.severity; note.severity = 'info'; }
    note.disposition = 'needs-review';
    note.undetermined = true;
    if (c.status !== 'absent') note.missingEvidence = ['confirm the deployed trust policy matches the one in the repository'];
  }
  return c;
}

/**
 * This repository's GitHub name (`owner/repo`), with the basis it came from: the `origin` remote of the scanned tree, else
 * `GITHUB_REPOSITORY` when the scan runs inside GitHub Actions on its own checkout. Null when neither names a GitHub repository;
 * the mismatched check is then not made, and the report says so.
 */
export function resolveOwnRepository(scanRoot, env = process.env) {
  if (scanRoot) {
    const r = spawnSync('git', hardenGitArgs(['config', '--get', 'remote.origin.url']), { cwd: scanRoot, env: hardenGitEnv({}), encoding: 'utf8' });
    const url = r.status === 0 ? String(r.stdout || '').trim() : '';
    const m = /^(?:https?:\/\/(?:[^@/]+@)?github\.com\/|git@github\.com:|ssh:\/\/git@github\.com\/)([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+?)(?:\.git)?\/?$/.exec(url);
    if (m) return { name: m[1], basis: 'git remote origin' };
  }
  if (env.GITHUB_ACTIONS === 'true' && /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(env.GITHUB_REPOSITORY || '') && env.GITHUB_WORKSPACE && scanRoot && path.resolve(env.GITHUB_WORKSPACE) === path.resolve(scanRoot)) {
    return { name: env.GITHUB_REPOSITORY, basis: 'GITHUB_REPOSITORY (GitHub Actions)' };
  }
  return null;
}
