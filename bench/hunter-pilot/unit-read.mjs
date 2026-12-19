#!/usr/bin/env node
// The product's own unit hunt (scanner/src/discovery/unit-hunt.js), run over a tree with a small model on the operator's login:
// the first `pool` units in the hunt's reading order, one prompt each, exactly the prompt the product builds. This is the reader
// run.mjs uses with `--focus=spots --reader=units --no-check`, so what is measured is what ships, not a prompt written for the bench.
//
// The model sees one function with its local view. It gets no advisory text, no label, no fix, no tools and no network. Replies
// are cached by model and prompt, so a re-run, the fixed tree's unchanged functions, and a second configuration that asks the
// same question cost nothing.
//
// Options: order 'surface' (the surface map, the product default) or 'structural' (the earlier order), concerns on or off.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { sourceFiles, rankFiles } from './surface-rank.mjs';
import { runSession, limitInfo, planStop } from './run.mjs';
import { buildProjectIR } from '../../scanner/src/ir/index.js';
import { runUnitHunt } from '../../scanner/src/discovery/unit-hunt.js';
import { runFileRead } from '../../scanner/src/discovery/file-read.js';

const STATE_ROOT = path.join(os.homedir(), '.cache', 'agentic-security', 'hunter-pilot', 'unit-read');
export const UNIT_READ_VERSION = 'unit-read/1';
const MAX_FILES = 1500;
const MAX_FILE_BYTES = 400_000;
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

// The whole instruction is the product's unit prompt, sent as the message. The system prompt only fixes the reply form.
export const SYSTEM = 'You are a careful security reviewer. Follow the instructions in the message exactly and reply with the JSON object it asks for and nothing else.';

/** The tree's source text. A very large tree is cut to its first files in the label-free file ranking, and says so. */
export function loadTree(root) {
  let files = sourceFiles(root); let cut = null;
  if (files.length > MAX_FILES) { cut = files.length; const keep = new Set(rankFiles(root).slice(0, MAX_FILES).map((r) => r.file)); files = files.filter((f) => keep.has(f)); }
  const fc = {};
  for (const rel of files) { try { if (fs.statSync(path.join(root, rel)).size <= MAX_FILE_BYTES) fc[rel] = fs.readFileSync(path.join(root, rel), 'utf8'); } catch { /* unreadable */ } }
  return { fc, cut };
}

export function unitReadOptions({ model = 'haiku', pool = 40, bin, plan, concurrency = 6, order = 'surface', concerns = true, reader = 'units', focus = 0 }) {
  const replyCache = path.join(STATE_ROOT, 'replies'); const emptyDir = path.join(STATE_ROOT, 'empty');
  for (const d of [replyCache, emptyDir]) fs.mkdirSync(d, { recursive: true });
  return { model, pool, bin: bin || path.join(os.homedir(), '.local', 'bin', 'claude'), replyCache, emptyDir, plan, concurrency, order, concerns, reader, focus };
}

/** One question to the model on the operator's login, answered from the reply cache when it was asked before. Throws when the plan ceiling stopped the run. */
export async function ask(prompt, o, acct) {
  const file = path.join(o.replyCache, `${sha(`${UNIT_READ_VERSION}|${o.model}|${sha(SYSTEM)}|${sha(prompt)}`)}.json`);
  if (fs.existsSync(file)) return JSON.parse(fs.readFileSync(file, 'utf8')).reply;
  if (acct.stopped) throw new Error('budget exhausted');
  const run = await runSession({ cwd: o.emptyDir, model: o.model, timeoutMs: 5 * 60000, bin: o.bin, tools: '', system: SYSTEM, stdin: prompt });
  if (run.error) throw new Error(run.error);
  const init = run.events.find((e) => e.type === 'system' && e.subtype === 'init');
  if (init?.apiKeySource && init.apiKeySource !== 'none') { acct.stopped = `refused: the session reported a key source (${init.apiKeySource})`; throw new Error('budget exhausted'); }
  const stop = planStop(limitInfo(run.events), o.plan); if (stop) acct.stopped = stop;
  const result = run.events.find((e) => e.type === 'result');
  if (run.timedOut || !result) throw new Error(run.timedOut ? 'timed out' : 'no result event');
  if (result.is_error) {
    if (/limit|quota|credit|not logged in|login/i.test(String(result.result))) { acct.stopped = `session error: ${String(result.result).slice(0, 120)}`; throw new Error('budget exhausted'); }
    throw new Error(`session error: ${String(result.result).slice(0, 120)}`);
  }
  acct.calls++; acct.usd += result.total_cost_usd || 0;
  fs.writeFileSync(file, JSON.stringify({ reply: String(result.result), model: init?.model || null, notionalUsd: result.total_cost_usd || 0 }));
  return String(result.result);
}

/**
 * Read one tree. Same return shape as triage.mjs's triageTree, one row per unit read, in reading order, so run.mjs scores it the
 * same way. The hunt's loop is serial; the prompts are collected first with a stand-in reader, asked concurrently, and the hunt
 * then runs against the stored replies.
 */
export async function triageTree(root, o) {
  if (o.reader === 'files') return readFilesTree(root, o);
  const { fc, cut } = loadTree(root);
  const { callGraph } = buildProjectIR(fc, { typeChecker: false });
  const ctx = { callGraph, fileContents: fc };
  const huntOpts = { maxUnits: o.pool, order: o.order, concerns: o.concerns };
  const prompts = [];
  await runUnitHunt(ctx, { ...huntOpts, llmInvoke: async (p) => { prompts.push(p); return '{"candidates":[]}'; } });
  const acct = { calls: 0, usd: 0, stopped: null }; let next = 0; let failed = 0;
  const worker = async () => { while (next < prompts.length) { const p = prompts[next++]; try { await ask(p, o, acct); } catch { failed++; } } };
  await Promise.all(Array.from({ length: o.concurrency || 6 }, worker));
  const hunt = await runUnitHunt(ctx, { ...huntOpts, llmInvoke: (p) => ask(p, o, acct) });
  const byUnit = new Map();
  for (const c of hunt.candidates) { if (!byUnit.has(c.unitId)) byUnit.set(c.unitId, []); byUnit.get(c.unitId).push({ line: c.line, cwe: c.cwe || '' }); }
  const read = hunt.runs.filter((r) => !r.degraded);
  const ranked = hunt.runs.map((r, i) => ({ file: r.file, unit: r.name, lexical: i + 1, risk: 1 - i / Math.max(1, hunt.runs.length), spots: byUnit.get(r.unit) || [] }));
  return { pool: prompts.length, failed: hunt.runs.length - read.length, calls: acct.calls, usd: acct.usd, stopped: acct.stopped, unfinished: !!acct.stopped && read.length < prompts.length, ranked, cut, units: hunt.units.length, flagged: byUnit.size };
}

/** The product's file read (scanner/src/discovery/file-read.js) over one tree: the first `pool` files of its own ranking. */
async function readFilesTree(root, o) {
  const { fc, cut } = loadTree(root);
  const opts = { maxFiles: o.pool, concerns: o.concerns, ...(o.focus > 0 ? { focusChars: o.focus } : {}) };
  // `--focus-chars=N`: the product's partial view of long files, which needs the project's call graph.
  let callGraph = null; if (o.focus > 0) { try { callGraph = buildProjectIR(fc, { typeChecker: false }).callGraph; } catch { callGraph = null; } }
  const prompts = [];
  await runFileRead({ fileContents: fc, callGraph }, { ...opts, llmInvoke: async (p) => { prompts.push(p); return '{"risk":0,"spots":[]}'; } });
  const acct = { calls: 0, usd: 0, stopped: null }; let next = 0;
  const worker = async () => { while (next < prompts.length) { const p = prompts[next++]; try { await ask(p, o, acct); } catch { /* counted by the read below */ } } };
  await Promise.all(Array.from({ length: o.concurrency || 6 }, worker));
  const read = await runFileRead({ fileContents: fc, callGraph }, { ...opts, llmInvoke: (p) => ask(p, o, acct) });
  // One row per candidate, already in the product's order (most confident first), so the scorer's first N are the product's first N.
  const ranked = read.candidates.map((c, i) => ({ file: c.file, lexical: i + 1, risk: 1 - i / Math.max(1, read.candidates.length), spots: [{ line: c.line, cwe: c.cwe || '' }] }));
  return { pool: prompts.length, failed: read.files.failed, calls: acct.calls, usd: acct.usd, stopped: acct.stopped, unfinished: !!acct.stopped && read.files.read < prompts.length, ranked, cut, files: read.files };
}
