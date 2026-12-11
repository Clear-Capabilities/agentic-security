// Zip slip / archive path traversal detection. CWE-22 via archive extraction.
//
// Java vulnerable patterns:
//   - ZipEntry.getName() concatenated into a File / Files.write path
//   - new File(outDir, entry.getName())  without subsequent canonical-prefix check
//
// Python vulnerable patterns:
//   - tarfile.open(...).extractall()      pre-3.12 default behaviour (CVE-2007-4559)
//   - tarfile member.name joined to output path
//   - zipfile.extract(...) / extractall() without path normalization
//
// Node.js vulnerable patterns:
//   - unzipper / yauzl entry.path written to disk without sanitization
//   - tar package: tar.extract({cwd, ...}) with cwd inside writable area
//
// Safe shapes (suppress the finding for the file):
//   Java:    canonicalPath check, .normalize() then startsWith(outDir.toPath())
//   Python:  shutil._extract_member with explicit filter; tarfile filter='data'
//   Node:    sanitize-filename, path.resolve + startsWith check

const JAVA_ZIP_ENTRY_NAME_RE = /\b(?:ZipEntry|TarArchiveEntry|ArchiveEntry|entry)\s*\.\s*getName\s*\(\s*\)/g;
const JAVA_NEW_FILE_WITH_ENTRY_RE = /\bnew\s+File\s*\([^)]*\b(?:entry|zipEntry|tarEntry|archiveEntry)\s*\.\s*getName\s*\(\s*\)/g;
const JAVA_SAFE_CANONICAL_RE = /\b(?:getCanonicalPath|toRealPath|toAbsolutePath|normalize)\s*\(/;
const JAVA_SAFE_STARTSWITH_RE = /\.\s*startsWith\s*\(\s*[a-zA-Z_$][\w$.]*(?:\.\s*(?:getCanonicalPath|toPath|toAbsolutePath))?\s*\(?/;

const PY_TARFILE_EXTRACTALL_RE = /\btarfile\.[\w_]+\([^)]*\)\s*\.\s*extractall\s*\(/g;
const PY_TARFILE_EXTRACTALL_SHORT_RE = /\b(?:tf|tar|archive|t)\s*\.\s*extractall\s*\(/g;
const PY_TARFILE_FILTER_RE = /\bextractall\s*\([^)]*\bfilter\s*=\s*(?:["']data["']|tarfile\.data_filter)/;
const PY_TARFILE_IMPORT_RE = /\bimport\s+tarfile\b|\bfrom\s+tarfile\b/;
const PY_TARFILE_NAME_JOIN_RE = /\b(?:os\.path\.join|Path|os\.path\.normpath)\s*\([^)]*\b(?:member|m|entry|info)\s*\.\s*name\b/g;
const PY_ZIPFILE_EXTRACT_RE = /\b(?:zipfile\.[\w_]+\([^)]*\)|zf|zip_file|archive)\s*\.\s*extract(?:all)?\s*\(/g;
const PY_ZIPFILE_IMPORT_RE = /\bimport\s+zipfile\b|\bfrom\s+zipfile\b/;

const NODE_UNZIPPER_ENTRY_RE = /\bentry\s*\.\s*path\b[\s\S]{0,80}?\b(?:fs\.|path\.|createWriteStream|writeFile|pipe\s*\(\s*fs\.)/g;
const NODE_TAR_EXTRACT_RE = /\b(?:tar)\s*\.\s*(?:extract|x)\s*\(\s*\{[^}]*\bcwd\b/g;

import { blankComments } from './_comment-strip.js';

function _lineOf(raw, idx) { return raw.substring(0, idx).split('\n').length; }

// Go (archive/zip, archive/tar). The entry name comes from the archive, so `filepath.Join(dest, f.Name)` is attacker-chosen unless the joined path is checked
// against `dest`. The check is looked for in the SAME FUNCTION as the use, and it must name the joined path (or the entry name), because a `HasPrefix` on some
// other value in the same function proves nothing about this one.
const GO_ARCHIVE_IMPORT_RE = /["`](?:archive\/(?:zip|tar)|github\.com\/(?:klauspost\/compress\/zip|mholt\/archiver(?:\/v\d+)?|mholt\/archives|bodgit\/sevenzip|nwaples\/rardecode(?:\/v\d+)?))["`]/;
const GO_ZIP_RANGE_RE = /\bfor\s+(?:\w+\s*,\s*)?(\w+)\s*:=\s*range\s+[\w.()]+?\.File\b/g;
const GO_TAR_NEXT_RE = /\b(\w+)\s*,\s*\w+\s*:?=\s*[\w.]+\.Next\s*\(\s*\)/g;
const GO_WRITE_SINKS = 'os\\.(?:Create|OpenFile|MkdirAll|Mkdir|WriteFile|Rename|Symlink|Link|Chmod|Remove|RemoveAll)|ioutil\\.WriteFile|afero\\.WriteFile|fs\\.(?:Create|OpenFile|MkdirAll|WriteFile)';
const GO_GUARD_CALL_RE = /\b(?:strings\.HasPrefix|filepath\.IsLocal|filepath\.Rel|filepath\.IsAbs|securejoin\.SecureJoin|SecureJoin|os\.OpenRoot|OpenInRoot)\s*\(|\bstrings\.Contains\s*\([^)]*[\"`]\.\.[\"`]/;

/** The text of the Go function around `idx`, by brace matching from the nearest preceding `func`. */
function _goFunctionAround(code, idx) {
  const start = code.lastIndexOf('\nfunc ', idx);
  const from = start === -1 ? 0 : start + 1;
  const open = code.indexOf('{', from);
  if (open === -1 || open > idx) return code.slice(from, Math.min(code.length, idx + 2000));
  let depth = 0; let inS = null;
  for (let i = open; i < code.length; i++) {
    const c = code[i];
    if (inS) { if (c === '\\' && inS !== '`') { i++; continue; } if (c === inS) inS = null; continue; }
    if (c === '"' || c === '`') { inS = c; continue; }
    if (c === "'") { const e = code.indexOf("'", i + 2); if (e !== -1 && e - i <= 4) { i = e; continue; } }
    if (c === '{') depth++;
    else if (c === '}') { depth--; if (depth === 0) return code.slice(from, i + 1); }
  }
  return code.slice(from);
}

function _scanGoArchive(fp, raw, push) {
  const code = blankComments(raw);
  if (!GO_ARCHIVE_IMPORT_RE.test(code)) return;
  // the names that hold an archive entry: `for _, f := range r.File`, `hdr, err := tr.Next()`
  const entries = new Set();
  for (const re of [GO_ZIP_RANGE_RE, GO_TAR_NEXT_RE]) { const r = new RegExp(re.source, re.flags); let m; while ((m = r.exec(code))) entries.add(m[1]); }
  if (!entries.size) return;
  const ent = `(?:${[...entries].map((e) => e.replace(/[$]/g, '\\$')).join('|')})`;
  const nameRef = `${ent}\\s*\\.\\s*Name\\b`;
  // a path built from the entry name: filepath.Join(x, f.Name) / path.Join / dest + "/" + f.Name
  const builtRe = new RegExp(`(\\w+)\\s*:?=\\s*(?:(?:filepath|path)\\.(?:Join|Clean)\\s*\\([^\\n]*?${nameRef}[^\\n]*\\)|[^\\n]*?\\+\\s*${nameRef}[^\\n]*|[^\\n]*?${nameRef}\\s*\\+[^\\n]*)`, 'g');
  const sinkRe = new RegExp(`\\b(?:${GO_WRITE_SINKS})\\s*\\(([^\\n]*)`, 'g');
  const lineOfIdx = (i) => _lineOf(raw, i);
  const flag = (idx, how) => {
    const line = lineOfIdx(idx);
    push({
      id: `zip-slip:${fp}:${line}:go`, file: fp, line,
      vuln: `Zip Slip: an archive entry name reaches a file operation (${how}) without a check that the result stays inside the extraction directory`,
      severity: 'high', cwe: 'CWE-22', stride: 'Tampering',
      snippet: (raw.split('\n')[line - 1] || '').trim().slice(0, 200),
      remediation: 'An archive entry may be named `../../x` or be absolute. After joining, clean the path and refuse it unless it is inside the destination: `target := filepath.Join(dest, f.Name); if !strings.HasPrefix(target, filepath.Clean(dest)+string(os.PathSeparator)) { return error }` (or `filepath.IsLocal(f.Name)` on Go 1.20+, or `os.Root` on Go 1.24+).',
      confidence: 0.8, parser: 'ZIP-SLIP',
    });
  };
  const handled = new Set();
  // 1) a variable built from the entry name, then used by a write
  let b;
  while ((b = builtRe.exec(code))) {
    const v = b[1];
    const fn = _goFunctionAround(code, b.index);
    const fnStart = code.indexOf(fn);
    // is the variable checked in this function? a guard call must mention it (or the entry name)
    const mention = new RegExp(`\\b${v}\\b|${nameRef}`);
    const guarded = fn.split('\n').some((l) => GO_GUARD_CALL_RE.test(l) && mention.test(l));
    if (guarded) { handled.add(b.index); continue; }
    const useRe = new RegExp(`\\b(?:${GO_WRITE_SINKS})\\s*\\([^\\n]*\\b${v}\\b`, 'g');
    useRe.lastIndex = 0;
    const use = useRe.exec(fn);
    if (use) { handled.add(b.index); flag(fnStart + use.index, 'built from the entry name'); }
  }
  // 2) the entry name used directly in a write
  let s;
  while ((s = sinkRe.exec(code))) {
    if (!new RegExp(nameRef).test(s[1])) continue;
    const fn = _goFunctionAround(code, s.index);
    const guarded = fn.split('\n').some((l) => GO_GUARD_CALL_RE.test(l) && new RegExp(nameRef).test(l));
    if (!guarded) flag(s.index, 'the entry name itself');
  }
}

export function scanZipSlip(fp, raw) {
  if (!raw || raw.length > 500_000) return [];
  const findings = [];
  const seen = new Set();
  const push = (f) => { if (!seen.has(f.id)) { seen.add(f.id); findings.push(f); } };

  if (/\.go$/i.test(fp) && !/_test\.go$/i.test(fp)) _scanGoArchive(fp, raw, push);

  if (/\.(?:java|kt|kts|scala|groovy)$/i.test(fp)) {
    const code = blankComments(raw);
    // File-wide suppression: canonical path + startsWith pair present
    const hasCanonical = JAVA_SAFE_CANONICAL_RE.test(code) && JAVA_SAFE_STARTSWITH_RE.test(code);
    if (!hasCanonical) {
      const re = new RegExp(JAVA_NEW_FILE_WITH_ENTRY_RE.source, JAVA_NEW_FILE_WITH_ENTRY_RE.flags);
      let m;
      while ((m = re.exec(code))) {
        const line = _lineOf(raw, m.index);
        push({
          id: `zip-slip:${fp}:${line}:java`,
          file: fp, line,
          vuln: 'Zip Slip: ZipEntry.getName() joined into output path without normalization',
          severity: 'high',
          cwe: 'CWE-22',
          stride: 'Tampering',
          snippet: (raw.split('\n')[line - 1] || '').trim().slice(0, 200),
          remediation: 'A zip entry name like `../../etc/passwd` lets an attacker write outside the extraction directory. Before any FileOutputStream / Files.write, canonicalize the joined path with `outFile.getCanonicalPath()` and verify `canonicalPath.startsWith(outDir.getCanonicalPath() + File.separator)`. Reject the entry on mismatch.',
          confidence: 0.85,
          parser: 'ZIP-SLIP',
        });
      }
    }
  }

  if (/\.py$/i.test(fp)) {
    const code = blankComments(raw, 'py');
    const importsTarfile = PY_TARFILE_IMPORT_RE.test(code);
    const importsZipfile = PY_ZIPFILE_IMPORT_RE.test(code);
    // Per-call safe-shape check: extract the call's argument list and look for
    // filter="data" / filter=tarfile.data_filter in the same call. File-level
    // suppression was too aggressive — a safe function later in the file would
    // hide an unsafe one earlier.
    /**
     * The OTHER real mitigation: intercept per-member extraction and refuse
     * any destination outside the target directory. Both halves are required —
     * GHSA-f42x-p2mx-hm8r's VULNERABLE revision also patched `_extract_member`,
     * but only to add a write bit, with no path validation. Recognising the
     * patch alone would therefore silence the vulnerable code too.
     *
     * `filter="data"` needs Python 3.12; this interception form is what
     * codebases supporting older Pythons actually ship, so treating it as
     * exotic left the finding surviving its own fix.
     */
    // Resolved through the ASSIGNED FUNCTION'S OWN BODY, never a text window.
    // A window is useless here: penelope.py is 5000+ lines, and any window
    // wide enough to reach the interceptor also sweeps up unrelated
    // os.path.realpath calls, which silenced the VULNERABLE revision too.
    const CONTAINMENT_RE = /\b(?:commonpath|realpath|abspath)\s*\(|\w{0,20}(?:is_?within|inside_?dir|safe_?path|within_?dir)\w{0,20}\s*\(|\.startswith\s*\(/i;
    const MEMBER_PATCH_RE = /\b_extract_member\s*=\s*([A-Za-z_]\w*)/g;
    /** Body of a Python `def name(...)`, by indentation. */
    const _pyBody = (name) => {
      const d = new RegExp(`^([ \\t]*)def\\s+${name}\\s*\\(`, 'm').exec(code);
      if (!d) return null;
      const indent = d[1].length;
      // Start at the line AFTER the signature. Slicing at the end of the
      // matched `def name(` leaves the rest of that same line as element 0
      // with zero indentation, which ends the body before it begins.
      const nl = code.indexOf('\n', d.index);
      if (nl === -1) return null;
      const rest = code.slice(nl + 1).split('\n');
      const body = [];
      for (const ln of rest) {
        if (ln.trim() && (ln.length - ln.trimStart().length) <= indent) break;
        body.push(ln);
      }
      return body.join('\n');
    };
    const _isContainmentGuardedExtract = () => {
      MEMBER_PATCH_RE.lastIndex = 0;
      let a;
      while ((a = MEMBER_PATCH_RE.exec(code))) {
        const body = _pyBody(a[1]);
        if (!body) continue;
        // The interceptor must REFUSE, not merely observe. penelope's
        // vulnerable revision also patched _extract_member — to add a write
        // bit (`args[0].mode |= 0o200`) with no validation and no early
        // return — so requiring a conditional refusal is what separates the
        // two revisions.
        const refuses = /\bif\b[\s\S]{0,400}?\b(?:return|raise|continue)\b/.test(body);
        if (refuses && CONTAINMENT_RE.test(body)) return true;
      }
      return false;
    };
    const _isFilteredExtract = (afterIdx) => {
      let depth = 0;
      let inS = null;
      for (let i = afterIdx; i < code.length && i < afterIdx + 500; i++) {
        const c = code[i];
        if (inS) {
          if (c === '\\') { i++; continue; }
          if (c === inS) inS = null;
          continue;
        }
        if (c === "'" || c === '"') { inS = c; continue; }
        if (c === '(') depth++;
        else if (c === ')') { depth--; if (depth === 0) {
          const args = code.substring(afterIdx, i);
          return /\bfilter\s*=\s*(?:["']data["']|tarfile\.data_filter)/.test(args);
        } }
      }
      return false;
    };
    if (importsTarfile) {
      const reA = new RegExp(PY_TARFILE_EXTRACTALL_RE.source, PY_TARFILE_EXTRACTALL_RE.flags);
      let m;
      while ((m = reA.exec(code))) {
        const openParen = m.index + m[0].length - 1; // position of '('
        if (_isFilteredExtract(openParen) || _isContainmentGuardedExtract()) continue;
        const line = _lineOf(raw, m.index);
        push({
          id: `zip-slip:${fp}:${line}:py-tarfile`,
          file: fp, line,
          vuln: 'Zip Slip: tarfile.extractall() without filter="data" (CVE-2007-4559)',
          severity: 'high',
          cwe: 'CWE-22',
          stride: 'Tampering',
          snippet: (raw.split('\n')[line - 1] || '').trim().slice(0, 200),
          remediation: 'Python 3.12+: pass `filter="data"` to extractall (or set TarFile.extraction_filter). For older Python: validate every member.name before extraction — reject paths containing `..`, absolute paths, or device files. The official guidance is in PEP 706.',
          confidence: 0.9,
          parser: 'ZIP-SLIP',
        });
      }
      const reB = new RegExp(PY_TARFILE_EXTRACTALL_SHORT_RE.source, PY_TARFILE_EXTRACTALL_SHORT_RE.flags);
      while ((m = reB.exec(code))) {
        const openParen = m.index + m[0].length - 1;
        if (_isFilteredExtract(openParen) || _isContainmentGuardedExtract()) continue;
        const line = _lineOf(raw, m.index);
        push({
          id: `zip-slip:${fp}:${line}:py-tarfile-bare`,
          file: fp, line,
          vuln: 'Zip Slip: tar.extractall() without filter="data" (CVE-2007-4559)',
          severity: 'high',
          cwe: 'CWE-22',
          stride: 'Tampering',
          snippet: (raw.split('\n')[line - 1] || '').trim().slice(0, 200),
          remediation: 'Python 3.12+: pass `filter="data"` to extractall. For older Python: validate every member.name (reject `..`, absolute paths, device files).',
          confidence: 0.85,
          parser: 'ZIP-SLIP',
        });
      }
      // Member by member: `for m in tf.getmembers(): tf.extract(m, dest)`. The loop is where a name check would sit, so its
      // absence is visible: no read of the member's name or link target, and no call that is handed the member, between the
      // loop header and the extract. The first extract of each loop is reported.
      const reC = /^([ \t]*)for[ \t]+([A-Za-z_]\w*)[ \t]+in[ \t]+([A-Za-z_][\w.]*?)(?:\.getmembers\(\s*\))?[ \t]*:/gm;
      while ((m = reC.exec(code))) {
        const [, indent, member, archive] = m;
        const bodyStart = m.index + m[0].length;
        // The loop body: following lines indented deeper than the `for`.
        let bodyEnd = bodyStart;
        for (const lm of code.slice(bodyStart).matchAll(/\n([ \t]*)(\S)/g)) {
          if (lm[1].length <= indent.length) { bodyEnd = bodyStart + lm.index; break; }
          bodyEnd = code.length;
        }
        const body = code.slice(bodyStart, bodyEnd);
        const ex = new RegExp(`\\b${archive.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*\\.\\s*extract\\(\\s*${member}\\b`).exec(body);
        if (!ex) continue;
        const openParen = bodyStart + ex.index + ex[0].indexOf('(');
        if (_isFilteredExtract(openParen) || _isContainmentGuardedExtract()) continue;
        const before = body.slice(0, ex.index);
        if (new RegExp(`\\b${member}\\s*\\.\\s*(?:name|path|linkname|linkpath|issym|islnk|isdev|isfile|isdir)\\b|\\b[A-Za-z_][\\w.]*\\(\\s*${member}\\b`).test(before)) continue;
        const line = _lineOf(raw, bodyStart + ex.index);
        push({
          id: `zip-slip:${fp}:${line}:py-tarfile-member`,
          file: fp, line,
          vuln: 'Zip Slip: tar members extracted one by one with no name check and no filter',
          severity: 'high',
          cwe: 'CWE-22',
          stride: 'Tampering',
          snippet: (raw.split('\n')[line - 1] || '').trim().slice(0, 200),
          remediation: 'Python 3.12+: pass `filter="data"` to extract. For older Python: resolve each member name under the destination and refuse one that leaves it, and refuse link members whose target does.',
          confidence: 0.85,
          parser: 'ZIP-SLIP',
        });
      }
    }
    if (importsTarfile) {
      const reC = new RegExp(PY_TARFILE_NAME_JOIN_RE.source, PY_TARFILE_NAME_JOIN_RE.flags);
      let m;
      while ((m = reC.exec(code))) {
        const line = _lineOf(raw, m.index);
        // Joining the name is how the containment check itself begins: resolve the joined path, compare it with the
        // destination, refuse. A relation test and a refusal in the ten lines that follow are that check, not its absence.
        const after = code.slice(m.index, m.index + 900).split('\n').slice(0, 11).join('\n');
        if (/\b(?:commonpath|commonprefix|startswith|is_relative_to|relative_to)\s*\(/.test(after) && /\b(?:raise|continue|return|abort|sys\.exit)\b/.test(after)) continue;
        push({
          id: `zip-slip:${fp}:${line}:py-tarfile-join`,
          file: fp, line,
          vuln: 'Zip Slip: tar member.name joined into output path without validation',
          severity: 'high',
          cwe: 'CWE-22',
          stride: 'Tampering',
          snippet: (raw.split('\n')[line - 1] || '').trim().slice(0, 200),
          remediation: 'Reject `member.name` if it contains `..`, starts with `/`, or is a device/symlink. Or migrate to extractall(filter="data").',
          confidence: 0.85,
          parser: 'ZIP-SLIP',
        });
      }
    }
    if (importsZipfile) {
      const re = new RegExp(PY_ZIPFILE_EXTRACT_RE.source, PY_ZIPFILE_EXTRACT_RE.flags);
      let m;
      while ((m = re.exec(code))) {
        const line = _lineOf(raw, m.index);
        push({
          id: `zip-slip:${fp}:${line}:py-zipfile`,
          file: fp, line,
          vuln: 'Zip Slip: zipfile.extract / extractall without path validation',
          severity: 'medium',
          cwe: 'CWE-22',
          stride: 'Tampering',
          snippet: (raw.split('\n')[line - 1] || '').trim().slice(0, 200),
          remediation: 'Python\'s ZipFile.extract sanitizes some absolute paths but still resolves `..` segments in many CPython versions. Validate every name explicitly, or restrict the writable directory and verify the final path stays inside it.',
          confidence: 0.7,
          parser: 'ZIP-SLIP',
        });
      }
    }
  }

  if (/\.(?:js|jsx|ts|tsx|mjs|cjs)$/i.test(fp)) {
    const code = blankComments(raw);
    const re = new RegExp(NODE_UNZIPPER_ENTRY_RE.source, NODE_UNZIPPER_ENTRY_RE.flags);
    let m;
    while ((m = re.exec(code))) {
      const line = _lineOf(raw, m.index);
      push({
        id: `zip-slip:${fp}:${line}:node-entry`,
        file: fp, line,
        vuln: 'Zip Slip: archive entry.path written to filesystem without sanitization',
        severity: 'high',
        cwe: 'CWE-22',
        stride: 'Tampering',
        snippet: (raw.split('\n')[line - 1] || '').trim().slice(0, 200),
        remediation: 'Validate entry.path with `path.resolve(outDir, entry.path)` then assert `resolved.startsWith(outDir + path.sep)`. Reject entries where this is false.',
        confidence: 0.7,
        parser: 'ZIP-SLIP',
      });
    }
  }

  return findings;
}
