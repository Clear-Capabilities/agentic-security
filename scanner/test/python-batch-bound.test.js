// Review M07: Python files are parsed in byte-bounded batches, one helper process each, with node ids that stay unique across
// batches, and cross-file analysis is unchanged.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { parsePythonFilesBatch } from '../src/ir/parser-py-cst.js';
import { runScan } from '../src/runScan.js';

const PY = spawnSync('python3', ['--version']).status === 0;
const skip = PY ? false : 'python3 is not available';

const FILES = {
  'app.py': 'from flask import Flask, request\nfrom helper import run\napp = Flask(__name__)\n\n@app.route("/x")\ndef x():\n    return run(request.args.get("c"))\n',
  'helper.py': 'import subprocess\n\ndef run(cmd):\n    return subprocess.check_output(cmd, shell=True)\n',
  'other.py': 'def noop(a):\n    b = a\n    return b\n',
};

function withBatchMb(mb, fn) {
  const prev = process.env.AGENTIC_SECURITY_PY_BATCH_MB;
  process.env.AGENTIC_SECURITY_PY_BATCH_MB = String(mb);
  return Promise.resolve().then(fn).finally(() => { if (prev === undefined) delete process.env.AGENTIC_SECURITY_PY_BATCH_MB; else process.env.AGENTIC_SECURITY_PY_BATCH_MB = prev; });
}

test('one file per batch: every file is parsed and node ids never collide', { skip }, async () => {
  await withBatchMb(0.000001, () => {
    const out = parsePythonFilesBatch(Object.entries(FILES).map(([file, content]) => ({ file, content })));
    assert.equal(out.length, 3);
    const ids = [];
    for (const f of out) for (const fn of f.functions) ids.push(...Object.keys(fn.cfg.nodes));
    assert.equal(new Set(ids).size, ids.length, 'node ids are unique across batches');
    assert.ok(ids.some((i) => /^pynb1_/.test(i)) && ids.some((i) => /^pynb2_/.test(i)), 'each batch carries its prefix');
  });
});

test('the cross-file flow is found with one batch and with one batch per file', { skip }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'py-batch-'));
  try {
    for (const [f, c] of Object.entries(FILES)) fs.writeFileSync(path.join(dir, f), c);
    const flows = async () => (await runScan(dir, { deep: true, deepInCi: true })).scan.findings
      .filter((f) => f.parser === 'IR-TAINT' && /CWE-78\b/.test(String(f.cwe))).map((f) => `${f.file}:${f.line}`).sort();
    const single = await withBatchMb(16, flows);
    const split = await withBatchMb(0.000001, flows);
    assert.ok(single.length >= 1, 'the cross-file flow is found (precondition)');
    assert.deepEqual(split, single);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
