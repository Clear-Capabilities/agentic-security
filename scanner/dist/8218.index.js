export const __webpack_esm_id__ = 8218;
export const __webpack_esm_ids__ = [8218];
export const __webpack_esm_modules__ = {

/***/ 78218
(__unused_webpack___webpack_module__, __webpack_exports__, __webpack_require__) {

/* harmony export */ __webpack_require__.d(__webpack_exports__, {
/* harmony export */   loadFreshLineageGraph: () => (/* binding */ loadFreshLineageGraph),
/* harmony export */   loadSignedGraph: () => (/* binding */ loadSignedGraph)
/* harmony export */ });
/* harmony import */ var node_fs__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(9627);
/* harmony import */ var _posture_state_dir_js__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(31174);
/* harmony import */ var _posture_integrity_js__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(71130);
// graph-loader.js — Milestone 3, sub-project Server, increment 1.
//
// Reads and VERIFIES the `.agentic-security/lineage-graph.json` artifact
// before `explore` is allowed to serve a single byte of it. Reuses
// `posture/integrity.js`'s `verifyLastScan` DIRECTLY (per the plan and the
// root CLAUDE.md's own instruction) — this module does not implement any
// signature comparison of its own. `verifyLastScan` already uses
// `crypto.timingSafeEqual` internally.
//
// Loaded ONCE at server startup (see bin/agentic-security.js's cmdExplore)
// and held in memory for the life of the process — this is a read-only,
// single-scan-snapshot server; a change to the graph on disk mid-session is
// out of scope for this increment (threat-model doc's own "P0 is
// read-only" framing).





/**
 * @param {string} scanRoot
 * @returns {{ok:true, graph:object} | {ok:false, reason:'missing'|'unsigned'|'tampered'|'malformed'|'wrong-revision', message:string}}
 *
 * Four, and only four, distinct failure reasons — each with its own clear
 * message so an operator knows exactly what to do next:
 *   - 'missing'  — no lineage-graph.json at all. Run a scan with
 *                  AGENTIC_SECURITY_LINEAGE_DEEP=1 first.
 *   - 'unsigned' — the graph exists but its .sig sibling does not
 *                  (verifyLastScan returns null). Refuse to serve an
 *                  unverifiable graph.
 *   - 'tampered' — the graph exists and has a .sig, but the signature does
 *                  not match the body (verifyLastScan returns false). The
 *                  file was modified after signing, or signed under a
 *                  different install key.
 *   - 'malformed' — the body passed signature verification but is not
 *                  valid JSON. Should not happen from a normal scan; the
 *                  file may be corrupted on disk after signing.
 */
function loadSignedGraph(scanRoot, { expectRevision = null } = {}) {
  const graphPath = (0,_posture_state_dir_js__WEBPACK_IMPORTED_MODULE_1__.statePath)(scanRoot, 'lineage-graph.json');
  const sigPath = graphPath + '.sig';

  if (!node_fs__WEBPACK_IMPORTED_MODULE_0__.existsSync(graphPath)) {
    return {
      ok: false,
      reason: 'missing',
      message: `No lineage graph found at ${graphPath}. Run a scan with AGENTIC_SECURITY_LINEAGE_DEEP=1 first (e.g. \`AGENTIC_SECURITY_LINEAGE_DEEP=1 agentic-security scan\`), then re-run \`agentic-security explore\`.`,
    };
  }

  let body;
  try {
    body = node_fs__WEBPACK_IMPORTED_MODULE_0__.readFileSync(graphPath, 'utf8');
  } catch (e) {
    return {
      ok: false,
      reason: 'missing',
      message: `Lineage graph found at ${graphPath} but could not be read: ${e && e.message ? e.message : e}.`,
    };
  }

  const verified = (0,_posture_integrity_js__WEBPACK_IMPORTED_MODULE_2__/* .verifyLastScan */ .Ef)(body, sigPath);
  if (verified === null) {
    return {
      ok: false,
      reason: 'unsigned',
      message: `Lineage graph at ${graphPath} has no signature file (${sigPath} is missing). Refusing to serve an unverifiable graph. Re-run the scan (AGENTIC_SECURITY_LINEAGE_DEEP=1) to regenerate both files together.`,
    };
  }
  if (verified === false) {
    return {
      ok: false,
      reason: 'tampered',
      message: `Lineage graph at ${graphPath} FAILED signature verification — its contents do not match ${sigPath}. The file may have been modified after the scan, or signed under a different install key. Refusing to serve a tampered graph. Re-run the scan to regenerate it.`,
    };
  }

  let graph;
  try {
    graph = JSON.parse(body);
  } catch (e) {
    return {
      ok: false,
      reason: 'malformed',
      message: `Lineage graph at ${graphPath} passed signature verification but is not valid JSON (${e && e.message ? e.message : e}). This should not happen from a normal scan — the file may be corrupted. Re-run the scan to regenerate it.`,
    };
  }

  // GA-03.7 (0.195.26): wrong-revision refusal. A caller that knows which
  // revision it expects (`dataflow view --expect-revision`) gets a graph
  // only when the graph records that revision; a graph that records none
  // cannot prove it and is refused for the same reason, never served on
  // the hope that it matches.
  if (expectRevision) {
    const have = graph && graph.scope && graph.scope.revision ? graph.scope.revision.commit : null;
    if (have !== expectRevision) {
      return {
        ok: false,
        reason: 'wrong-revision',
        message: have
          ? `Lineage graph at ${graphPath} was built from revision ${have}, not the expected ${expectRevision}. Re-run the scan on the expected revision.`
          : `Lineage graph at ${graphPath} records no revision, so it cannot be shown to match the expected ${expectRevision}. Re-run the scan inside the repository (AGENTIC_SECURITY_LINEAGE_DEEP=1) so the graph records its revision.`,
      };
    }
  }
  return { ok: true, graph };
}

/**
 * Load .agentic-security/lineage-graph.json ONLY when it is genuinely
 * fresh for THIS scan — never merely because a file happens to exist on
 * disk. Shared by every caller that signs or narrates a graph:-derived
 * compliance claim (M4 sub-project 6c's final whole-branch review found
 * the identical staleness gap independently reachable from
 * `attest --obligations` AND `compliance --walkthrough`, and required
 * this predicate to live in exactly one place rather than being
 * copy-pasted per caller — a safety check that drifts between two
 * near-identical inline copies is worse than one shared bug).
 *
 * `.agentic-security/lineage-graph.json` is only rewritten when a scan
 * actually finishes building a graph (`if (scan.lineageGraph)` in
 * bin/agentic-security.js's persistence code) — an ordinary non-deep
 * rescan, or a deep scan whose lineage build fails, leaves whatever file
 * was there from an earlier successful deep scan untouched. Loading that
 * stale graph and joining it to the CURRENT scan's other data would let a
 * caller assert a graph-derived fact (e.g. "transit protected") about
 * code that has since changed.
 *
 * `enabled: true` in `scan.scanHealth.lineageAnalysis` does NOT by itself
 * mean the build succeeded — engine.js sets it the moment
 * AGENTIC_SECURITY_LINEAGE_DEEP=1 is read, before the build even starts,
 * and leaves it `true` even when the build later throws (only `failure`
 * gets set in that case). `requested && enabled` alone therefore still
 * accepts a stale graph after a failed rebuild — reproduced live via the
 * scan's own already-shipped fault-injection fixture
 * (test/lineage-fault-injection.test.js) before this `failure === null`
 * check was added.
 *
 * @param {string} scanRoot
 * @param {object} scan - the parsed last-scan.json for the CURRENT scan
 * @returns {{graph:object|null, fresh:boolean, loaded:ReturnType<typeof loadSignedGraph>}}
 *   `fresh` is true only when a signed graph loaded successfully AND this
 *   scan's own scanHealth confirms lineage analysis was requested,
 *   enabled, and did not fail. `graph` is `loaded.graph` when fresh, else
 *   `null` — never the stale file, even when one exists on disk.
 *   `loaded` is the raw `loadSignedGraph` result, so a caller can still
 *   distinguish "no file at all" from "a file exists but isn't fresh" for
 *   its own disclosure message.
 */
function loadFreshLineageGraph(scanRoot, scan) {
  const la = scan?.scanHealth?.lineageAnalysis;
  const requested = la?.requested === true;
  const enabled = la?.enabled === true;
  const failure = la?.failure ?? null;
  const loaded = loadSignedGraph(scanRoot);
  const fresh = loaded.ok && requested && enabled && failure === null;
  return { graph: fresh ? loaded.graph : null, fresh, loaded };
}


/***/ }

};
