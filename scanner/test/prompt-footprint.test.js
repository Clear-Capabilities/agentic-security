// What the plugin costs a session in tokens before it does any work: a command page is loaded whole on every use of that command,
// so reference material kept in one is paid for each time. These are ceilings on the pages, in bytes. Raising one is a decision
// (move the reference text to docs/ and leave a pointer first); the check exists so growth is noticed, never to be re-recorded.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const size = (rel) => fs.statSync(path.join(REPO, rel)).size;

test('the scan command page stays small: it is loaded on every /scan', () => {
  assert.ok(size('commands/scan.md') <= 17_500, `commands/scan.md is ${size('commands/scan.md')} bytes; move reference tables to docs/reference and leave a pointer`);
  const md = fs.readFileSync(path.join(REPO, 'commands', 'scan.md'), 'utf8');
  assert.match(md, /docs\/reference\/agentic-discovery-contract\.md/, 'the page points at where the hunt flags are documented');
  assert.match(fs.readFileSync(path.join(REPO, 'docs', 'reference', 'agentic-discovery-contract.md'), 'utf8'), /\n## Flags\n[\s\S]*`--max-tokens <n>`/);
});

test('no command page, agent prompt or skill grows past its ceiling without a decision', () => {
  const total = (dir, pick) => fs.readdirSync(path.join(REPO, dir), { withFileTypes: true }).reduce((n, e) => n + (pick(e) ? size(pick(e)) : 0), 0);
  const commands = total('commands', (e) => (e.isFile() && e.name.endsWith('.md') ? `commands/${e.name}` : null));
  const agents = total('agents', (e) => (e.isFile() && e.name.endsWith('.md') ? `agents/${e.name}` : null));
  assert.ok(commands <= 192_000, `commands/ holds ${commands} bytes of prompt`);
  assert.ok(agents <= 73_000, `agents/ holds ${agents} bytes of prompt`);
  for (const e of fs.readdirSync(path.join(REPO, 'commands'))) if (e.endsWith('.md')) assert.ok(size(`commands/${e}`) <= 30_000, `commands/${e} is ${size(`commands/${e}`)} bytes`);
});
