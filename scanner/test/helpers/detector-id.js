// The stable id the DETECTOR gives the first finding of `src` at `file` (optionally the first of a CWE).
//
// A fix is verified against a finding the rescan can reproduce (0.228.21): a fixture that names a made-up id describes a
// finding nothing reported, and the verifier now says so. Tests that exercise a successful apply therefore put a real
// weakness on disk and use the id the engine itself issues for it.
import { runFullScan } from '../../src/engine.js';

export const WEAK_HASH_SRC = "const c=require('crypto');const h=c.createHash('md5');\n";

export async function detectorId(file, src, cwe = null) {
  const scan = await runFullScan({ fileContents: { [file]: src }, scanRoot: null, provenance: false }, () => {});
  const all = [...(scan.findings || []), ...(scan.secrets || []), ...(scan.logicVulns || [])];
  const f = all.find((x) => x && x.stableId && (!cwe || cwe.test(String(x.cwe))));
  if (!f) throw new Error(`the detector reports no ${cwe || 'finding'} for ${file}; pick a fixture it does report`);
  return f.stableId;
}
