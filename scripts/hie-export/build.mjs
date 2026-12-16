#!/usr/bin/env node
// Builds `hie-export.json` (schema `hie-export/1`) for a Haskell project that is ALREADY BUILT with `-fwrite-ide-info`. An operator
// step: it reads the `.hie` files the operator's own build wrote, through `HieExport.hs` (GHC's own `.hie` reader), and never builds,
// configures or runs anything from the project.
//
//   node scripts/hie-export/build.mjs --root <project> --hie-dir <dir holding .hie files> [--ghc <ghc>] [--out <dir under root>]
//
// The reader is compiled once per GHC version into the operator cache (`~/.cache/agentic-security/hie-export/<version>/`), because the
// `.hie` format belongs to the GHC version that wrote it; `--ghc` must name that version. A source file whose bytes differ from what the
// compiler read (FNV-1a of the source the `.hie` file carries) is left out and listed under `stale`: the export describes exactly the
// tree it was taken from, and the importer re-checks every file's SHA-256 against the tree it scans.
//
// Beyond the fields `hie-export/1` requires, each reference carries `file`, `col`, the module-qualified target in `to`, and, for a name
// defined in the project, `toFile`/`toLine`, and the defining unit (package) in `unit`. `instances` names, for each class-method use, the
// instance declaration GHC built its dictionary from. Readers of version 1 ignore both.
import { execFileSync, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SCHEMA = 'hie-export/1';
const MAX_HIE_FILES = 20000;
// Build directories the scanner never reads (language/discovery.js prunes the same ones).
const BUILD_OUTPUT = /(?:^|\/)(?:dist-newstyle|\.stack-work|\.cabal-sandbox|\.direnv)\//;
// The version of the reader's output, not of the scanner: an export stays valid across scanner releases.
const READER_VERSION = '1';

function args(argv) {
  const o = { ghc: 'ghc', out: '.agentic-security/hie' };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i];
    if (k === '--root') o.root = argv[++i];
    else if (k === '--hie-dir') o.hieDir = argv[++i];
    else if (k === '--ghc') o.ghc = argv[++i];
    else if (k === '--out') o.out = argv[++i];
    else throw new Error(`unknown argument ${k}`);
  }
  if (!o.root || !o.hieDir) throw new Error('usage: build.mjs --root <project> --hie-dir <dir> [--ghc <ghc>] [--out <dir under root>]');
  return o;
}

export function fnv1a64(buf) {
  let h = 0xcbf29ce484222325n;
  for (const b of buf) { h ^= BigInt(b); h = (h * 0x100000001b3n) & 0xffffffffffffffffn; }
  return h.toString(16);
}

function hieFiles(dir) {
  const out = [];
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) walk(p);
      else if (e.name.endsWith('.hie')) out.push(p);
      if (out.length > MAX_HIE_FILES) throw new Error(`more than ${MAX_HIE_FILES} .hie files under ${dir}`);
    }
  };
  walk(dir);
  return out.sort();
}

/** The compiled reader for this GHC, built on first use. Returns its path. */
export function readerBinary(ghc) {
  const version = execFileSync(ghc, ['--numeric-version'], { encoding: 'utf8' }).trim();
  const dir = path.join(process.env.XDG_CACHE_HOME || path.join(os.homedir(), '.cache'), 'agentic-security', 'hie-export', version);
  const bin = path.join(dir, 'hie-export');
  const src = path.join(HERE, 'HieExport.hs');
  const stamp = crypto.createHash('sha256').update(fs.readFileSync(src)).digest('hex');
  const stampFile = path.join(dir, 'source.sha256');
  // The stamp is written only after a successful compile, so a stamp that matches names a binary built from this source.
  let built = null;
  try { built = fs.readFileSync(stampFile, 'utf8').trim(); } catch { built = null; }
  if (built === stamp) return { bin, version };
  fs.mkdirSync(path.join(dir, 'build'), { recursive: true });
  const r = spawnSync(ghc, ['-O', '-package', 'ghc', '-outputdir', path.join(dir, 'build'), '-o', bin, src], { encoding: 'utf8', env: { ...process.env, GHC_ENVIRONMENT: '-' } });
  if (r.status !== 0) throw new Error(`compiling the reader with ${ghc} ${version} failed:\n${(r.stderr || r.stdout || '').slice(-2000)}`);
  fs.writeFileSync(stampFile, stamp + '\n');
  return { bin, version };
}

/** Turn the reader's lines into an export document. `readSource(rel)` returns the current bytes of a root-relative file or null. */
export function assembleExport(lines, { root, readSource, compilerVersion, toolVersion }) {
  const files = new Map(); // src -> { rel, ok }
  const stale = [];
  const decls = [];
  const refs = [];
  const insts = [];
  const relOf = (src) => {
    if (typeof src !== 'string' || !src) return null;
    const abs = path.resolve(root, src);
    const rel = path.relative(root, abs).split(path.sep).join('/');
    return rel && !rel.startsWith('..') && !path.isAbsolute(rel) ? rel : null;
  };
  // A module the build generated (cabal's `Paths_<pkg>`, anything under a build directory) is not a file the scan reads: the scanner
  // prunes these directories. Describing one would make the importer reject the whole export as describing a missing file.
  const excluded = [];
  const isBuildOutput = (rel) => BUILD_OUTPUT.test(rel);
  for (const line of lines) {
    if (!line.trim()) continue;
    const o = JSON.parse(line);
    if (o.kind === 'file') {
      const rel = relOf(o.src);
      if (rel && isBuildOutput(rel)) { excluded.push(rel); files.set(o.src, { rel, ok: false, buildOutput: true }); continue; }
      const cur = rel ? readSource(rel) : null;
      const ok = !!cur && cur.length === o.bytes && fnv1a64(cur) === o.fnv;
      if (!ok) stale.push(rel || o.src);
      files.set(o.src, { rel, ok, sha256: ok ? crypto.createHash('sha256').update(cur).digest('hex') : null, text: ok ? cur.toString('utf8') : null });
    } else if (o.kind === 'decl') decls.push(o);
    else if (o.kind === 'ref') refs.push(o);
    else if (o.kind === 'inst') insts.push(o);
  }
  const good = (src) => { const f = files.get(src); return f && f.ok ? f : null; };
  const declarations = [];
  const declsByFile = new Map();
  for (const d of decls) {
    const f = good(d.src);
    if (!f) continue;
    const rec = { name: d.name, file: f.rel, startLine: d.start, endLine: d.end };
    declarations.push(rec);
    if (!declsByFile.has(f.rel)) declsByFile.set(f.rel, []);
    declsByFile.get(f.rel).push(rec);
  }
  const references = [];
  for (const r of refs) {
    const f = good(r.src);
    if (!f) continue;
    // the enclosing top-level declaration: the narrowest one whose span holds the line
    let owner = null;
    for (const d of declsByFile.get(f.rel) || []) {
      if (r.line < d.startLine || r.line > d.endLine) continue;
      if (!owner || d.endLine - d.startLine < owner.endLine - owner.startLine) owner = d;
    }
    if (!owner) continue;
    const toRel = r.toSrc ? relOf(r.toSrc) : null;
    references.push({ from: owner.name, to: r.to, line: r.line, file: f.rel, col: r.col, toFile: toRel && good(r.toSrc) ? toRel : null, toLine: toRel && good(r.toSrc) ? r.toLine : null, ...(typeof r.unit === 'string' ? { unit: r.unit } : {}) });
  }
  // The instance each class-method use dispatches to, only when both the use and the instance declaration are in current project files.
  const instances = [];
  for (const i of insts) {
    const f = good(i.src), g = good(i.instSrc);
    if (!f || !g) continue;
    instances.push({ file: f.rel, line: i.line, col: i.col, method: i.method, instFile: g.rel, instLine: i.instLine });
  }
  const fileList = [...files.values()].filter((f) => f.ok).map((f) => ({ path: f.rel, sha256: f.sha256 })).sort((a, b) => (a.path < b.path ? -1 : 1));
  return {
    schemaVersion: SCHEMA,
    compiler: { name: 'ghc', version: compilerVersion },
    tool: { name: 'agentic-security-hie-export', version: toolVersion },
    files: fileList,
    declarations,
    references,
    instances,
    stale: stale.sort(),
    excluded: excluded.sort(),
  };
}

function main() {
  const o = args(process.argv.slice(2));
  const root = fs.realpathSync(o.root);
  const hieDir = path.resolve(root, o.hieDir);
  const outDir = path.resolve(root, o.out);
  if (!outDir.startsWith(root + path.sep)) throw new Error('--out must be a directory under the root');
  const list = hieFiles(hieDir);
  if (!list.length) throw new Error(`no .hie files under ${hieDir} (build with -fwrite-ide-info -hiedir <dir>)`);
  const { bin, version } = readerBinary(o.ghc);
  const lines = [];
  for (let i = 0; i < list.length; i += 200) {
    const r = spawnSync(bin, list.slice(i, i + 200), { encoding: 'utf8', maxBuffer: 1 << 30 });
    if (r.status !== 0) throw new Error(`the reader failed on ${list.slice(i, i + 200)[0]}: ${(r.stderr || '').slice(-1000)}`);
    lines.push(...r.stdout.split('\n'));
  }
  const doc = assembleExport(lines, {
    root, compilerVersion: version, toolVersion: READER_VERSION,
    // A path the compiler recorded is read only inside the root and never through a link (the read is of an open descriptor's file).
    readSource: (rel) => {
      const p = path.resolve(root, rel);
      if (!p.startsWith(root + path.sep)) return null;
      let fd = null;
      try { fd = fs.openSync(p, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0)); return fs.fstatSync(fd).isFile() ? fs.readFileSync(fd) : null; }
      catch { return null; } finally { if (fd !== null) fs.closeSync(fd); }
    },
  });
  fs.mkdirSync(outDir, { recursive: true });
  const out = path.join(outDir, 'hie-export.json');
  fs.writeFileSync(out, JSON.stringify(doc, null, 2) + '\n');
  process.stdout.write(`hie-export: ${doc.files.length} files, ${doc.declarations.length} declarations, ${doc.references.length} references${doc.stale.length ? `, ${doc.stale.length} stale and left out` : ''}${doc.excluded.length ? `, ${doc.excluded.length} build-generated and left out` : ''} -> ${path.relative(root, out)}\n`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { main(); } catch (e) { process.stderr.write(`hie-export: ${e.message}\n`); process.exit(1); }
}
