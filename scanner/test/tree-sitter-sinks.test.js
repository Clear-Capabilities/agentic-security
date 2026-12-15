import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanTreeSitterRust } from '../src/sast/tree-sitter-sinks.js';
import { isTreeSitterAvailable, treeSitterLangOf } from '../src/ir/tree-sitter-loader.js';

const VULN = 'fn run(input: String){ std::process::Command::new("sh").arg("-c").arg(input).output(); }';

test('loader maps long-tail extensions to languages', () => {
  assert.equal(treeSitterLangOf('a.rs'), 'rust');
  assert.equal(treeSitterLangOf('C.sol'), 'solidity');
  assert.equal(treeSitterLangOf('x.go'), 'go');
  assert.equal(treeSitterLangOf('y.js'), null); // first-class IR parser; not tree-sitter's job
});

test('detector is a no-op without the opt-in flag', async () => {
  delete process.env.AGENTIC_SECURITY_TREE_SITTER;
  assert.deepEqual(await scanTreeSitterRust('a.rs', VULN), []);
});

test('flag on: AST-accurate Rust shell-spawn detection (degrades if dep absent)', async () => {
  process.env.AGENTIC_SECURITY_TREE_SITTER = '1';
  try {
    const available = await isTreeSitterAvailable();
    const vuln = await scanTreeSitterRust('a.rs', VULN);
    if (!available) {
      // Optional dependency missing → must degrade to [], never throw.
      assert.deepEqual(vuln, []);
      return;
    }
    assert.equal(vuln.length, 1);
    assert.equal(vuln[0].cwe, 'CWE-78');
    assert.equal(vuln[0].parser, 'TREE-SITTER');

    // Direct (no-shell) invocation is safe.
    assert.equal((await scanTreeSitterRust('a.rs', 'fn r(){ std::process::Command::new("ls").arg("-la").output(); }')).length, 0);
    // Shell with a literal command is safe.
    assert.equal((await scanTreeSitterRust('a.rs', 'fn r(){ std::process::Command::new("sh").arg("-c").arg("echo hi").output(); }')).length, 0);
    // The AST advantage: the dangerous pattern inside a COMMENT must NOT fire.
    assert.equal((await scanTreeSitterRust('a.rs', '// Command::new("sh").arg("-c").arg(input)\nfn r(){}')).length, 0);
    // Non-rust files ignored.
    assert.equal((await scanTreeSitterRust('a.go', VULN)).length, 0);
  } finally {
    delete process.env.AGENTIC_SECURITY_TREE_SITTER;
  }
});

// Review M03: every syntax tree the detector parses is deleted once, on success and when walking it throws. The tree lives in the
// WebAssembly heap, which JavaScript garbage collection does not free.
test('every parsed Rust tree is deleted exactly once, including when the walk throws', async (t) => {
  process.env.AGENTIC_SECURITY_TREE_SITTER = '1';
  try {
    const { getParserFor } = await import('../src/ir/tree-sitter-loader.js');
    const parser = await getParserFor('rust');
    if (!parser) { t.skip('optional tree-sitter dependency absent'); return; }
    const realParse = parser.parse.bind(parser);
    let created = 0; let deleted = 0; let throwOnWalk = false;
    const setParse = (fn) => Object.defineProperty(parser, 'parse', { value: fn, configurable: true, writable: true });
    setParse((src) => {
      const tree = realParse(src); created++;
      const realDelete = tree.delete.bind(tree);
      let once = false;
      tree.delete = () => { assert.equal(once, false, 'deleted twice'); once = true; deleted++; realDelete(); };
      if (!throwOnWalk) return tree;
      return new Proxy(tree, { get(target, prop) { if (prop === 'rootNode') throw new Error('walk failed'); const v = target[prop]; return typeof v === 'function' ? v.bind(target) : v; } });
    });
    try {
      for (let i = 0; i < 20; i++) assert.equal((await scanTreeSitterRust('a.rs', VULN)).length, 1);
      assert.equal(created, 20); assert.equal(deleted, 20);
      throwOnWalk = true;
      await assert.rejects(scanTreeSitterRust('a.rs', VULN), /walk failed/);
      assert.equal(created, 21); assert.equal(deleted, 21, 'the tree is deleted on the exceptional exit too');
    } finally { setParse(realParse); }
  } finally { delete process.env.AGENTIC_SECURITY_TREE_SITTER; }
});
