// Scanner accuracy: Nix build-time values, unverifiable conditions, and who supplies a pipeline input.
//
// Reduced fixtures for three requirements of the accuracy field report (P0-8, P1-2, P1-3) and two of the reliability
// review (DET-03, DET-05). Every case is written here, a few lines each; nothing is taken from a scanned project.
// Each requirement is pinned in both directions: the build-time or trusted shape is silent, and the shape that differs
// from it by the one fact that matters still fires.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeNixScripts } from '../src/language/nix-script-taint.js';
import { analyzeNixosHardening } from '../src/language/nixos-hardening.js';
import { scanPipeline, scanPipelineProject } from '../src/sast/pipeline.js';
import { analyzeWorkflow, forwardedInputs, capUndetermined } from '../src/sast/workflow-flow.js';
import { applyOidcTrust, classifyOidcTrust, scanOidcTrustPolicy, mergeOidcNotes } from '../src/sast/oidc-trust.js';
import { mkTestTmp } from './helpers/tmp.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const NIX_FIX = path.join(HERE, 'fixtures', 'nix-script-taint');
const lines = (...l) => l.join('\n') + '\n';
const nix = (files) => analyzeNixScripts({ files });
const rules = (r, rule) => r.findings.filter((f) => f.rule === rule);
const kinds = (f) => [...new Set(f.origins.map((o) => o.kind).filter((k) => k !== 'constant'))].sort();
const actionable = (r) => r.findings.filter((f) => f.severity !== 'info');

// ════════════════════════════════════════════════════════════════════════════
// P0-8  Nix interpolation of build-time values is not shell injection
// ════════════════════════════════════════════════════════════════════════════

test('[P0-8.2] a package, a derivation output and the store-path helpers are store paths, in any shell position', () => {
  const r = nix({
    'pkg.nix': lines(
      '{ pkgs, lib, stdenv }:',
      'let',
      '  gen = pkgs.runCommand "gen" { } "mkdir -p $out";',
      '  tool = pkgs.writeShellApplication { name = "tool"; text = "true"; };',
      'in stdenv.mkDerivation {',
      '  name = "x";',
      "  buildPhase = ''",
      '    ${pkgs.foo}/bin/foo --check',
      '    ${pkgs.foo} --version',
      '    export PATH=${lib.makeBinPath [ pkgs.coreutils pkgs.gnused ]}:$PATH',
      '    export LD_LIBRARY_PATH=${lib.makeLibraryPath [ pkgs.zlib ]}',
      '    export XDG_DATA_DIRS=${lib.makeSearchPath "share" [ pkgs.hicolor ]}',
      '    ${lib.getExe pkgs.jq} . input.json',
      '    ${lib.getBin pkgs.git}/bin/git status',
      '    cp -r ${gen} work',
      '    ${tool}/bin/tool',
      "  '';",
      '}',
    ),
  });
  assert.ok(r.scripts.some((x) => x.attrPath === 'buildPhase'), 'the build script was analyzed');
  assert.deepEqual(r.findings, [], JSON.stringify(r.findings.map((f) => [f.rule, f.line, f.origins])));
  // the flows are still recorded, as store paths: silence here is a judgement, not a skipped script
  assert.ok(r.flows.length >= 8);
  assert.ok(r.flows.every((f) => f.origins.every((k) => k === 'store' || k === 'constant')), JSON.stringify(r.flows.map((f) => f.origins)));
});

test('[P0-8.2] the store-path helpers do not launder an operator option used directly beside them', () => {
  const r = nix({
    'module.nix': lines(
      '{ config, pkgs, lib, ... }: {',
      "  systemd.services.a.script = ''",
      '    export PATH=${lib.makeBinPath [ pkgs.coreutils ]}:$PATH',
      '    rm -rf ${config.services.a.stateDir}',
      "  '';",
      '}',
    ),
  });
  const inj = rules(r, 'nix-shell-injection');
  assert.equal(inj.length, 1);
  assert.equal(inj[0].line, 4);
  assert.deepEqual(kinds(inj[0]), ['configuration']);
});

test('[P0-8.3] builtins.readFile of a file inside the repository is first-party script text', () => {
  const inside = nix({
    'nix/pkg.nix': lines(
      '{ pkgs }:',
      'pkgs.writeShellScriptBin "deploy" \'\'',
      '  ${builtins.readFile ./script.sh}',
      '  ${builtins.readFile ../lib/common.sh}',
      "''",
    ),
  });
  assert.deepEqual(inside.findings, []);
  assert.ok(inside.flows.every((f) => f.origins.every((k) => k === 'constant')), 'the text is a constant of the repository');
});

test('[P0-8.3] builtins.readFile of a path outside the repository still fires, and a path leaving the scanned tree is a question', () => {
  const outside = nix({
    'pkg.nix': lines(
      '{ pkgs }:',
      'pkgs.writeShellScriptBin "deploy" \'\'',
      '  ${builtins.readFile /etc/deploy/hook.sh}',
      "''",
    ),
  });
  const inj = rules(outside, 'nix-shell-injection');
  assert.equal(inj.length, 1);
  assert.deepEqual(kinds(inj[0]), ['attacker']);
  assert.equal(inj[0].severity, 'high');
  assert.match(inj[0].origins[0].detail, /outside the repository/);

  const climbs = nix({
    'pkg.nix': lines(
      '{ pkgs }:',
      'pkgs.writeShellScriptBin "deploy" \'\'',
      '  ${builtins.readFile ../../elsewhere/hook.sh}',
      "''",
    ),
  });
  assert.equal(climbs.findings.length, 1);
  assert.equal(climbs.findings[0].severity, 'info');
  assert.equal(climbs.findings[0].undetermined, true);
});

const MK = lines(
  '{ pkgs, name, target }:',
  'pkgs.writeShellScript name \'\'',
  '  rm -rf ${target}',
  '  ${name} --run',
  "''",
);

test('[P0-8.1] a function argument supplied by another file of the same repository is build-time input', () => {
  // alone: nothing says who calls it
  assert.deepEqual(nix({ 'mk.nix': MK }).findings, []);
  // called with literals and packages, by import and by callPackage
  const r = nix({
    'mk.nix': MK,
    'default.nix': lines(
      '{ pkgs ? import <nixpkgs> { } }:',
      'let dir = "/var/cache/app"; in {',
      '  a = import ./mk.nix { inherit pkgs; name = "clean"; target = dir; };',
      '  b = pkgs.callPackage ./mk.nix { name = "purge"; target = "${pkgs.app}/share"; };',
      '}',
    ),
  });
  assert.deepEqual(r.findings, [], JSON.stringify(r.findings.map((f) => [f.rule, f.file, f.line, f.origins])));
  const arg = r.flows.find((f) => f.file === 'mk.nix' && f.origins.includes('argument'));
  assert.ok(arg, 'the flow still says the value is an argument');
});

test('[P0-8.1] the same argument is a finding when a caller passes a NixOS string option, at the place it lands', () => {
  const r = nix({
    'mk.nix': MK,
    'module.nix': lines(
      '{ config, pkgs, lib, ... }:',
      'let cfg = config.services.app; in {',
      '  options.services.app.dataDir = lib.mkOption { type = lib.types.str; default = "/var/lib/app"; };',
      '  config.systemd.services.app.serviceConfig.ExecStart = import ./mk.nix { inherit pkgs; name = "clean"; target = cfg.dataDir; };',
      '}',
    ),
  });
  const inj = rules(r, 'nix-shell-injection');
  assert.equal(inj.length, 1, JSON.stringify(r.findings.map((f) => [f.rule, f.file, f.line])));
  assert.equal(inj[0].file, 'mk.nix'); assert.equal(inj[0].line, 3);
  assert.deepEqual(kinds(inj[0]), ['configuration']);
  assert.match(inj[0].origins.find((o) => o.kind === 'configuration').detail, /services\.app\.dataDir/);
  assert.equal(inj[0].severity, 'medium');
  assert.equal(inj[0].externalControl, 'operator-configuration');
  const files = new Set(inj[0].chain.map((h) => h.file));
  assert.ok(files.has('module.nix') && files.has('mk.nix'), 'the chain names the caller and the script');
  // `name` is a literal at that call site: the other interpolation is still silent
  assert.ok(!r.findings.some((f) => f.line === 4));
});

test('[P0-8.1] an argument filled from builtins.getEnv, by callPackage or through a local helper, is outside input', () => {
  const viaCallPackage = nix({
    'mk.nix': MK,
    'default.nix': lines(
      '{ pkgs }:',
      'pkgs.callPackage ./mk.nix { name = "clean"; target = builtins.getEnv "CLEAN_DIR"; }',
    ),
  });
  const a = rules(viaCallPackage, 'nix-shell-injection');
  assert.equal(a.length, 1);
  assert.deepEqual(kinds(a[0]), ['attacker']);
  assert.equal(a[0].severity, 'high');
  assert.equal(a[0].externalControl, 'outside-input');

  const helper = (value) => nix({
    'default.nix': lines(
      '{ pkgs, config, ... }:',
      'let',
      '  mkClean = dir: pkgs.writeShellScript "clean" \'\'',
      '    rm -rf ${dir}',
      "  '';",
      `in { a = mkClean ${value}; }`,
    ),
  });
  assert.deepEqual(kinds(rules(helper('(builtins.getEnv "CLEAN_DIR")'), 'nix-shell-injection')[0]), ['attacker']);
  assert.deepEqual(kinds(rules(helper('config.services.app.dataDir'), 'nix-shell-injection')[0]), ['configuration']);
  assert.deepEqual(helper('"/var/cache/app"').findings, [], 'the same helper applied to a literal');
  assert.deepEqual(helper('pkgs.app').findings, [], 'the same helper applied to a package');
});

test('[P0-8.1] a caller that escapes the option before passing it protects the argument', () => {
  const r = nix({
    'mk.nix': MK,
    'module.nix': lines(
      '{ config, pkgs, lib, ... }: {',
      '  x = import ./mk.nix { inherit pkgs; name = "clean"; target = lib.escapeShellArg config.services.app.dataDir; };',
      '}',
    ),
  });
  assert.deepEqual(r.findings, []);
});

test('[P0-8.1] names taken from a parameter by `with` have that parameter\'s origin', () => {
  const overlay = nix({
    'overlay.nix': lines(
      'final: prev: {',
      '  tool = with final; writeShellScriptBin "tool" \'\'',
      '    ${coreutils}/bin/ls',
      '    exec ${helper} "$@"',
      "  '';",
      '}',
    ),
  });
  assert.deepEqual(overlay.findings, []);
  const module = nix({
    'module.nix': lines(
      '{ config, pkgs, ... }: with config.services.a; {',
      "  systemd.services.a.script = ''",
      '    rm -rf ${stateDir}',
      "  '';",
      '}',
    ),
  });
  assert.deepEqual(kinds(rules(module, 'nix-shell-injection')[0]), ['configuration']);
});

test('[P0-8.4] builtins.readFile of a derivation built in the same expression is the project\'s own build output', () => {
  const r = nix({
    'pkg.nix': lines(
      '{ pkgs }:',
      'let',
      '  gen = pkgs.runCommand "gen" { } "echo true > $out";',
      '  tree = pkgs.runCommand "tree" { } "mkdir $out; echo true > $out/list";',
      'in pkgs.writeShellScriptBin "run" \'\'',
      '  ${builtins.readFile gen}',
      '  ${builtins.readFile "${tree}/list"}',
      '  ${builtins.readFile (pkgs.runCommand "inline" { } "echo true > $out")}',
      '  ${builtins.readFile (pkgs.fetchurl { url = "https://example.invalid/a.sh"; sha256 = "0000000000000000000000000000000000000000000000000000"; })}',
      "''",
    ),
  });
  assert.deepEqual(r.findings, [], JSON.stringify(r.findings.map((f) => [f.line, f.origins])));
  assert.ok(!r.flows.some((f) => f.origins.includes('attacker')), 'no outside-origin claim for import-from-derivation');
});

test('[P0-8.4] content fetched WITHOUT a hash and read at evaluation time is still outside input', () => {
  const r = nix({
    'pkg.nix': lines(
      '{ pkgs }:',
      'let src = builtins.fetchTarball "https://example.invalid/latest.tar.gz"; in',
      'pkgs.writeShellScriptBin "run" \'\'',
      '  ${builtins.readFile "${src}/install.sh"}',
      '  ${builtins.readFile (builtins.fetchurl "https://example.invalid/a.sh")}',
      "''",
    ),
  });
  const inj = rules(r, 'nix-shell-injection');
  assert.equal(inj.length, 2, JSON.stringify(r.findings.map((f) => [f.line, f.origins])));
  for (const f of inj) { assert.deepEqual(kinds(f), ['attacker']); assert.match(f.origins[0].detail, /without a hash/); }
});

test('[P0-8.5] unquoted $out, $src and $NIX_BUILD_TOP in a build script are builder-assigned and not reported', () => {
  const r = nix({
    'pkg.nix': lines(
      '{ stdenv, runCommand }:',
      '{',
      '  a = stdenv.mkDerivation {',
      '    name = "a";',
      "    installPhase = ''",
      '      rm -rf $out/share/doc',
      '      cp -r $src/data $out/',
      '      rm -rf $NIX_BUILD_TOP/tmp ${TMPDIR}/scratch',
      "    '';",
      '  };',
      '  b = runCommand "b" { } \'\'',
      '    mkdir -p $out && rm -rf $out/.cache',
      "  '';",
      '}',
    ),
  });
  assert.deepEqual(r.findings, [], JSON.stringify(r.findings.map((f) => [f.rule, f.line])));
});

test('[P0-8.5] an unquoted variable the builder does not assign, and $out outside a build, keep the quoting advice', () => {
  const build = nix({
    'pkg.nix': lines(
      '{ stdenv }:',
      'stdenv.mkDerivation {',
      '  name = "a";',
      "  installPhase = ''",
      '    rm -rf $STAGING/old',
      "  '';",
      '}',
    ),
  });
  assert.deepEqual(build.findings.map((f) => [f.rule, f.line]), [['nix-shell-unquoted-expansion', 5]]);
  const service = nix({
    'module.nix': lines(
      '{ pkgs, ... }: {',
      "  systemd.services.a.script = ''",
      '    rm -rf $out/old',
      "  '';",
      '}',
    ),
  });
  assert.deepEqual(service.findings.map((f) => f.rule), ['nix-shell-unquoted-expansion'], 'a service script is not run by the builder');
});

test('[P0-8 acceptance] the existing fixtures for environment reads and NixOS-option injection still fire', () => {
  const load = (d) => Object.fromEntries(fs.readdirSync(path.join(NIX_FIX, d)).filter((f) => f.endsWith('.nix')).map((f) => [f, fs.readFileSync(path.join(NIX_FIX, d, f), 'utf8')]));
  const cross = rules(nix(load('cross-file')), 'nix-shell-injection');
  assert.equal(cross.length, 2);
  assert.ok(cross.some((f) => f.severity === 'high' && kinds(f).join() === 'attacker' && /getEnv/.test(f.origins.map((o) => o.detail).join(' '))));
  assert.ok(cross.some((f) => f.severity === 'medium' && f.origins.some((o) => o.kind === 'configuration' && /services\.backup\.target/.test(o.detail))));
  const origins = nix(load('origins'));
  assert.deepEqual(origins.findings.map((f) => kinds(f).join('+')).sort(), ['attacker', 'configuration', 'configuration']);
});

test('[P0-8 acceptance] a declared NixOS string option reaches a shell command; a declared integer option does not', () => {
  const mod = (type) => nix({
    'module.nix': lines(
      '{ config, lib, pkgs, ... }:',
      'let cfg = config.services.mirror; in {',
      `  options.services.mirror.remote = lib.mkOption { type = lib.types.${type}; };`,
      "  config.systemd.services.mirror.script = ''",
      '    ${pkgs.rsync}/bin/rsync -a /srv/ ${cfg.remote}',
      "  '';",
      '}',
    ),
  });
  for (const t of ['str', 'lines']) {
    const inj = rules(mod(t), 'nix-shell-injection');
    assert.equal(inj.length, 1, t);
    assert.deepEqual(kinds(inj[0]), ['configuration']);
    assert.equal(inj[0].severity, 'medium');
  }
  assert.deepEqual(mod('port').findings, []);
  assert.deepEqual(mod('ints.positive').findings, []);
});

test('[P1-2 general rule] a Nix value whose origin could not be resolved is a question at info, never a rated finding', () => {
  const r = nix({
    'module.nix': lines(
      '{ pkgs, ... }: {',
      "  systemd.services.a.script = ''",
      '    rm -rf ${notBoundAnywhere}',
      "  '';",
      '}',
    ),
  });
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0].severity, 'info');
  assert.equal(r.findings[0].undetermined, true);
  assert.equal(r.findings[0].externalControl, 'not-shown');
  assert.deepEqual(actionable(r), []);
});

// ════════════════════════════════════════════════════════════════════════════
// DET-05  Nix configuration context
// ════════════════════════════════════════════════════════════════════════════

test('[DET-05] quoting advice is kept apart from evidence of outside control', () => {
  const r = nix({
    'module.nix': lines(
      '{ config, pkgs, ... }: {',
      "  systemd.services.a.script = ''",
      '    rm -rf $SCRATCH/old',
      '    rm -rf ${config.services.a.stateDir}',
      '    cp ${builtins.getEnv "SRC"} /tmp/x',
      "  '';",
      '}',
    ),
  });
  const advice = rules(r, 'nix-shell-unquoted-expansion')[0];
  assert.equal(advice.advice, 'quoting');
  assert.equal(advice.externalControl, 'not-shown', 'a shell variable shows nobody in control of it');
  assert.ok(!advice.origins.some((o) => o.kind === 'attacker' || o.kind === 'configuration'));
  const inj = rules(r, 'nix-shell-injection');
  assert.deepEqual(inj.map((f) => f.externalControl).sort(), ['operator-configuration', 'outside-input']);
  assert.ok(inj.every((f) => f.advice === undefined));
});

test('[DET-05] reformatting a declaration or moving it within the file does not change a script classification', () => {
  const body = ['rm -rf ${cfg.stateDir}', '${pkgs.app}/bin/app --dir ${builtins.getEnv "APP_DIR"}', 'export PATH=${lib.makeBinPath [ pkgs.coreutils ]}:$PATH', 'rm -rf $SCRATCH/old'];
  const original = lines(
    '{ config, pkgs, lib, ... }:',
    'let cfg = config.services.app; in {',
    '  networking.hostName = "h";',
    "  systemd.services.app.script = ''",
    ...body.map((l) => `    ${l}`),
    "  '';",
    '  services.openssh.enable = false;',
    '}',
  );
  const reformatted = lines(
    '{ config',
    ', pkgs',
    ', lib',
    ', ...',
    '}:',
    '',
    'let',
    '  cfg =',
    '    config.services.app;',
    'in',
    '{',
    '  networking.hostName = "h";',
    '',
    '  systemd.services.app.script =',
    "    ''",
    ...body.map((l) => `        ${l}`),
    "    '';",
    '',
    '  services.openssh.enable = false;',
    '}',
  );
  const moved = lines(
    '{ config, pkgs, lib, ... }:',
    'let cfg = config.services.app; in {',
    '  services.openssh.enable = false;',
    '  systemd.services = {',
    '    app = {',
    "      script = ''",
    ...body.map((l) => `        ${l}`),
    "      '';",
    '    };',
    '  };',
    '  networking.hostName = "h";',
    '}',
  );
  // classification = everything about a finding except where the text sits
  const classify = (src) => nix({ 'module.nix': src }).findings.map((f) => [f.rule, f.severity, kinds(f).join('+'), f.externalControl, f.sink.kind, f.sink.command, f.sink.context, f.attrPath, f.advice || null].join(' | ')).sort();
  const base = classify(original);
  assert.equal(base.length, 3, base.join('\n'));
  assert.deepEqual(classify(reformatted), base);
  assert.deepEqual(classify(moved), base);
});

test('[DET-05] a service identity question is scoped to the module declaration, and is stable under reformatting and moving', () => {
  const original = lines(
    '{ config, pkgs, lib, ... }:',
    '{',
    '  networking.hostName = "h";',
    '  systemd.services.worker = {',
    '    wantedBy = [ "multi-user.target" ];',
    '    serviceConfig.ExecStart = "${pkgs.hello}/bin/hello";',
    '  };',
    '}',
  );
  const reformatted = lines(
    '{ config, pkgs, lib, ... }:',
    '',
    '{',
    '  networking.hostName = "h";',
    '',
    '  systemd.services.worker =',
    '    {',
    '      wantedBy =',
    '        [ "multi-user.target" ];',
    '      serviceConfig.ExecStart =',
    '        "${pkgs.hello}/bin/hello";',
    '    };',
    '}',
  );
  const moved = lines(
    '{ config, pkgs, lib, ... }:',
    '{',
    '  systemd.services.worker.serviceConfig = { ExecStart = "${pkgs.hello}/bin/hello"; };',
    '  networking.hostName = "h";',
    '  systemd.services.worker.wantedBy = [ "multi-user.target" ];',
    '}',
  );
  const identity = (src) => analyzeNixosHardening({ entry: 'configuration.nix', files: { 'configuration.nix': src } }).findings
    .filter((f) => f.family === 'service-identity')
    .map((f) => ({ rule: f.rule, severity: f.severity, subject: f.subject, identitySource: f.identitySource, identityScope: f.identityScope, finalUnit: f.finalUnit, conditional: f.conditional }));
  const base = identity(original);
  assert.equal(base.length, 1);
  assert.equal(base[0].rule, 'service-runs-as-root');
  assert.equal(base[0].subject, 'systemd.services.worker');
  assert.equal(base[0].identityScope, 'module-declaration');
  assert.equal(base[0].finalUnit, 'not-evaluated');
  assert.deepEqual(identity(reformatted), base);
  assert.deepEqual(identity(moved), base);
  // and it is a real distinction: a declared user answers the question
  const withUser = original.replace('wantedBy', 'serviceConfig.User = "worker";\n    wantedBy');
  assert.deepEqual(identity(withUser), []);
});

// ════════════════════════════════════════════════════════════════════════════
// P1-2  A condition the scanner cannot verify is not a high-severity finding
// ════════════════════════════════════════════════════════════════════════════

const WF = '.github/workflows/';
const oidcNotes = (fs2) => fs2.filter((f) => /^Pipeline: OIDC id-token: write/.test(f.vuln));
const DEPLOY = lines(
  'name: deploy',
  'on: [push]',
  'permissions:',
  '  contents: read',
  'jobs:',
  '  build:',
  '    runs-on: ubuntu-latest',
  '    permissions:',
  '      id-token: write',
  '      contents: read',
  '    steps:',
  '      - uses: cloud/login@0123456789abcdef0123456789abcdef01234567',
  '        with:',
  '          role-to-assume: arn:aws:iam::123456789012:role/ci',
  '  publish:',
  '    runs-on: ubuntu-latest',
  '    permissions:',
  '      id-token: write',
  '    steps:',
  '      - run: echo publish',
);

test('[P1-2] a workflow that grants id-token: write gets one informational note, not a finding per job and not an audience finding', () => {
  const r = scanPipeline(`${WF}deploy.yml`, DEPLOY);
  const notes = oidcNotes(r);
  assert.equal(notes.length, 1, 'two jobs, one note');
  assert.equal(notes[0].severity, 'info');
  assert.equal(notes[0].disposition, 'needs-review');
  assert.equal(notes[0].undetermined, true);
  assert.deepEqual(notes[0].jobs, ['build', 'publish']);
  assert.ok(!r.some((f) => /\baud\b|audience/i.test(f.vuln)), 'the audience is fixed by the action that requests the token');
  assert.ok(!r.some((f) => f.severity === 'high' || f.severity === 'critical'));
  // a commented grant is not a grant
  assert.equal(oidcNotes(scanPipeline(`${WF}x.yml`, DEPLOY.replace(/^( +)id-token: write$/gm, '$1# id-token: write'))).length, 0);
});

test('[P1-2] a workflow that does not parse as YAML gets the same single note from the line rule', () => {
  const broken = DEPLOY + '  : : bad: [\n';
  assert.equal(analyzeWorkflow(`${WF}deploy.yml`, broken), null, 'the fixture really is unparseable');
  const notes = oidcNotes(scanPipeline(`${WF}deploy.yml`, broken));
  assert.equal(notes.length, 1);
  assert.equal(notes[0].severity, 'info');
  assert.equal(notes[0].undetermined, true);
});

test('[P1-2] the notes of a repository fold into one that lists every workflow, whatever the repository shows about the policy', () => {
  const all = [];
  for (const n of ['a', 'b', 'c']) all.push(...scanPipeline(`${WF}${n}.yml`, DEPLOY));
  all.push({ id: 'other', vuln: 'Something else', severity: 'high', file: 'x.js', line: 1 });
  assert.equal(oidcNotes(all).length, 3);
  const c = applyOidcTrust(all, {});
  assert.equal(c.status, 'absent');
  const notes = oidcNotes(all);
  assert.equal(notes.length, 1, 'one note per repository');
  assert.deepEqual(notes[0].workflows, [`${WF}a.yml`, `${WF}b.yml`, `${WF}c.yml`]);
  assert.equal(notes[0].workflowCount, 3);
  for (const n of ['a', 'b', 'c']) assert.ok(notes[0].description.includes(`${WF}${n}.yml`));
  assert.equal(notes[0].severity, 'info');
  assert.equal(notes[0].disposition, 'needs-review');
  assert.equal(all.length, 2, 'unrelated findings are untouched');
  assert.equal(all.find((f) => f.id === 'other').severity, 'high');
  // idempotent
  assert.equal(mergeOidcNotes(all), notes[0]); assert.equal(all.length, 2);
});

const TF = (condition) => lines(
  'resource "aws_iam_role" "ci" {',
  '  name = "ci"',
  '  assume_role_policy = jsonencode({',
  '    Version = "2012-10-17"',
  '    Statement = [{',
  '      Effect    = "Allow"',
  '      Action    = "sts:AssumeRoleWithWebIdentity"',
  '      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }',
  condition,
  '    }]',
  '  })',
  '}',
);
const AUD_ONLY = '      Condition = { StringEquals = { "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com" } }';
const SUB_PINNED = '      Condition = { StringEquals = { "token.actions.githubusercontent.com:sub" = "repo:acme/app:environment:production" } }';

test('[P1-2] a trust policy in the repository that names the GitHub issuer without a subject condition is one high finding, at the policy', () => {
  for (const cond of ['', AUD_ONLY]) {
    const r = scanPipeline('infra/iam.tf', TF(cond));
    assert.equal(r.length, 1, cond);
    assert.equal(r[0].severity, 'high');
    assert.match(r[0].vuln, /trust policy has no subject condition/);
    assert.equal(r[0].file, 'infra/iam.tf');
    assert.equal(r[0].line, 8, 'the line that names the issuer');
    assert.equal(r[0].undetermined, undefined, 'this one is evidence, not a question');
  }
  const json = '{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRoleWithWebIdentity","Principal":{"Federated":"arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"}}]}';
  assert.equal(scanOidcTrustPolicy('policies/trust.json', json).length, 1);
  const cfn = lines('Resources:', '  Role:', '    Type: AWS::IAM::Role', '    Properties:', '      AssumeRolePolicyDocument:', '        Statement:', '          - Effect: Allow', '            Action: sts:AssumeRoleWithWebIdentity', '            Principal:', '              Federated: arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com');
  assert.equal(scanOidcTrustPolicy('cloudformation/role.yaml', cfn).length, 1);
});

test('[P1-2] a policy with a pinning subject, a subject the scanner cannot read, and a mere mention of the issuer are not high', () => {
  assert.deepEqual(scanPipeline('infra/iam.tf', TF(SUB_PINNED)), []);
  // policy-document style: the key and its value are apart
  const doc = lines(
    'data "aws_iam_policy_document" "trust" {',
    '  statement {',
    '    actions = ["sts:AssumeRoleWithWebIdentity"]',
    '    principals { type = "Federated" identifiers = [aws_iam_openid_connect_provider.gh.arn] }',
    '    condition {',
    '      test     = "StringLike"',
    '      variable = "token.actions.githubusercontent.com:sub"',
    '      values   = ["repo:acme/app:ref:refs/heads/main"]',
    '    }',
    '  }',
    '}',
  );
  assert.deepEqual(scanOidcTrustPolicy('infra/trust.tf', doc), []);
  assert.equal(classifyOidcTrust({ 'infra/trust.tf': doc }).status, 'restrictive');
  // the value comes from a variable: nothing is shown either way
  const viaVar = doc.replace('["repo:acme/app:ref:refs/heads/main"]', 'var.allowed_subjects');
  assert.deepEqual(scanOidcTrustPolicy('infra/trust.tf', viaVar), []);
  assert.equal(classifyOidcTrust({ 'infra/trust.tf': viaVar }).status, 'undetermined');
  // registering the identity provider is not a trust statement
  const provider = 'resource "aws_iam_openid_connect_provider" "gh" {\n  url = "https://token.actions.githubusercontent.com"\n  client_id_list = ["sts.amazonaws.com"]\n}\n';
  assert.deepEqual(scanOidcTrustPolicy('infra/provider.tf', provider), []);
  assert.equal(classifyOidcTrust({ 'infra/provider.tf': provider }).status, 'absent');
  // a workflow that checks a signature against the issuer is not a policy either
  const verify = 'on: push\njobs:\n  v:\n    runs-on: x\n    steps:\n      - run: verify --certificate-oidc-issuer https://token.actions.githubusercontent.com image\n';
  assert.equal(classifyOidcTrust({ '.github/workflows/verify.yml': verify }).status, 'absent');
  assert.ok(!scanPipeline('.github/workflows/verify.yml', verify).some((f) => f.severity === 'high'));
  // and the wildcard subject keeps firing: it is a condition that restricts nothing
  const wild = scanOidcTrustPolicy('infra/iam.tf', TF(SUB_PINNED.replace('repo:acme/app:environment:production', 'repo:acme/*')));
  assert.equal(wild.length, 1); assert.equal(wild[0].severity, 'high'); assert.match(wild[0].vuln, /admits any repository/);
});

test('[P1-2 general rule] a finding whose claim is "could not determine" is capped at info; one with evidence is not', () => {
  const fsx = [
    { id: 'a', vuln: 'Flagged by its detector', severity: 'high', undetermined: true },
    { id: 'b', vuln: 'Token audience not verifiable from the repository', severity: 'high' },
    { id: 'c', vuln: 'Reachability could not be determined', severity: 'medium' },
    { id: 'd', vuln: 'SQL injection via string concatenation', severity: 'high' },
    { id: 'e', vuln: 'Signature cannot be verified offline', severity: 'critical' },
    { id: 'f', vuln: 'Already a note', severity: 'info', undetermined: true },
  ];
  assert.equal(capUndetermined(fsx), 4);
  const by = Object.fromEntries(fsx.map((f) => [f.id, f]));
  for (const id of ['a', 'b', 'c', 'e']) { assert.equal(by[id].severity, 'info', id); assert.equal(by[id].undetermined, true); assert.equal(by[id].severityCap, 'undetermined'); }
  assert.equal(by.a.originalSeverity, 'high'); assert.equal(by.e.originalSeverity, 'critical');
  assert.equal(by.d.severity, 'high'); assert.equal(by.d.undetermined, undefined);
  assert.equal(by.f.originalSeverity, undefined);
  assert.equal(capUndetermined(fsx), 0, 'idempotent');
});

test('[P1-2 acceptance] end to end: many workflows give one OIDC note; a Terraform trust policy lacking a subject gives exactly one high finding', async () => {
  const { runScan } = await import('../src/runScan.js');
  const { toJSON } = await import('../src/report/index.js');
  const mk = (extra) => {
    const d = mkTestTmp('acc-nixci-oidc-');
    const w = (rel, c) => { fs.mkdirSync(path.dirname(path.join(d, rel)), { recursive: true }); fs.writeFileSync(path.join(d, rel), c); };
    w('package.json', '{}');
    for (const n of ['build', 'deploy', 'release', 'nightly']) w(`${WF}${n}.yml`, DEPLOY.replace('name: deploy', `name: ${n}`));
    for (const [rel, c] of Object.entries(extra)) w(rel, c);
    return d;
  };
  const scanOf = async (d) => { const { scan, meta } = await runScan(d, {}); return toJSON(scan, meta).findings; };
  const isOidc = (f) => /OIDC/.test(f.vuln);

  const none = (await scanOf(mk({}))).filter(isOidc);
  assert.equal(none.length, 1, JSON.stringify(none.map((f) => [f.vuln, f.file, f.severity])));
  assert.equal(none[0].severity, 'info');
  assert.equal(none[0].oidcTrust.status, 'absent');
  for (const n of ['build', 'deploy', 'release', 'nightly']) assert.ok(none[0].description.includes(`${WF}${n}.yml`), n);

  const open = (await scanOf(mk({ 'infra/iam.tf': TF(AUD_ONLY) }))).filter(isOidc);
  const high = open.filter((f) => f.severity === 'high' || f.severity === 'critical');
  assert.equal(high.length, 1, JSON.stringify(open.map((f) => [f.vuln, f.file, f.severity])));
  assert.equal(high[0].file, 'infra/iam.tf');
  assert.equal(open.filter((f) => /^Pipeline: OIDC/.test(f.vuln)).length, 1);
  assert.equal(open.find((f) => /^Pipeline: OIDC/.test(f.vuln)).severity, 'info');

  const pinned = (await scanOf(mk({ 'infra/iam.tf': TF(SUB_PINNED) }))).filter(isOidc);
  assert.equal(pinned.length, 1);
  assert.equal(pinned[0].severity, 'info');
  assert.equal(pinned[0].oidcTrust.status, 'restrictive');
});

// ════════════════════════════════════════════════════════════════════════════
// P1-3 and DET-03  Pipeline inputs: who supplies them, and where they land
// ════════════════════════════════════════════════════════════════════════════

const shellCtx = (fs2) => fs2.filter((f) => /interpolated into shell context/.test(f.vuln));
const NOTIFY = lines(
  'name: deploy to production',
  'on:',
  '  workflow_dispatch:',
  '    inputs:',
  '      version:',
  '        description: version to deploy',
  '        required: true',
  '        type: string',
  'jobs:',
  '  deploy:',
  '    runs-on: ubuntu-latest',
  '    steps:',
  '      - name: Deploy ${{ github.event.inputs.version }}',
  '        env:',
  '          VERSION: ${{ github.event.inputs.version }}',
  '        run: ./deploy.sh "$VERSION"',
  '      - name: notify',
  '        uses: chat/notify-action@0123456789abcdef0123456789abcdef01234567',
  '        with:',
  '          channel-id: deploys',
  '          payload: |',
  '            {',
  '              "text": "Deployed ${{ github.event.inputs.version }} by ${{ github.actor }}",',
  '              "blocks": [{ "type": "section", "text": { "type": "mrkdwn", "text": "version ${{ inputs.version }}" } }]',
  '            }',
);

test('[P1-3 acceptance] a workflow_dispatch input inside an action\'s JSON payload produces no finding', () => {
  assert.deepEqual(scanPipeline(`${WF}deploy-to-prod.yml`, NOTIFY), []);
  // the same file when the YAML analyzer cannot read it: the line rule must not call a payload a shell
  const broken = NOTIFY + '  : : bad: [\n';
  assert.equal(analyzeWorkflow(`${WF}deploy-to-prod.yml`, broken), null);
  assert.deepEqual(scanPipeline(`${WF}deploy-to-prod.yml`, broken), []);
});

test('[P1-3] a dispatch input written straight into a run: script is still not an outsider\'s value', () => {
  const y = NOTIFY.replace('run: ./deploy.sh "$VERSION"', 'run: ./deploy.sh ${{ github.event.inputs.version }}');
  assert.deepEqual(shellCtx(scanPipeline(`${WF}deploy-to-prod.yml`, y)), []);
});

const REUSABLE = lines(
  'on:',
  '  workflow_call:',
  '    inputs:',
  '      environment:',
  '        type: string',
  '        required: true',
  '      image:',
  '        type: string',
  'jobs:',
  '  ship:',
  '    runs-on: ubuntu-latest',
  '    steps:',
  '      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567',
  '        with:',
  '          ref: ${{ inputs.image }}',
  '      - uses: cloud/deploy-action@0123456789abcdef0123456789abcdef01234567',
  '        with:',
  '          environment: ${{ inputs.environment }}',
  '          image: registry.example.invalid/app:${{ inputs.image }}',
  '      - run: echo "shipping ${{ inputs.image }} to ${{ inputs.environment }}"',
);

test('[P1-3] inputs.* of a reusable workflow passed to actions through with: produce no finding', () => {
  assert.deepEqual(scanPipeline(`${WF}ship.yml`, REUSABLE), []);
});

test('[P1-3] the same reusable workflow is reported where the value lands once a caller forwards an outsider\'s event field into it', () => {
  const caller = (value, trigger = 'pull_request_target') => lines(
    `on: ${trigger}`,
    'jobs:',
    '  call:',
    '    uses: ./.github/workflows/ship.yml',
    '    with:',
    '      environment: staging',
    `      image: ${value}`,
  );
  const hostile = { [`${WF}ship.yml`]: REUSABLE, [`${WF}pr.yml`]: caller('${{ github.event.pull_request.head.ref }}') };
  assert.deepEqual(forwardedInputs(hostile), { [`${WF}ship.yml`]: { image: { origin: 'github.event.pull_request.head.ref', via: `${WF}pr.yml` } } });
  const r = scanPipelineProject(hostile);
  const shell = shellCtx(r);
  assert.equal(shell.length, 1, JSON.stringify(r.map((f) => [f.vuln, f.line])));
  assert.equal(shell[0].file, `${WF}ship.yml`);
  assert.equal(shell[0].severity, 'critical');
  assert.equal(shell[0].inputOrigin, 'github.event.pull_request.head.ref');
  assert.equal(shell[0].inputOriginKind, 'forwarded-input');
  assert.match(shell[0].privilegeBoundary, /input "image" is filled by \.github\/workflows\/pr\.yml/);
  assert.match(shell[0].snippet, /inputs\.image/);
  // the trusted input beside it (`environment`) is not part of any finding
  assert.ok(!r.some((f) => /inputs\.environment/.test(f.snippet || '')));
  // every project finding is caused by the forwarded input: nothing the per-file pass already reported is repeated
  assert.ok(r.every((f) => f.inputOriginKind === 'forwarded-input'));

  // a caller that passes a literal, a trusted context value or its own trusted input forwards nothing
  for (const v of ['v1.2.3', '${{ github.sha }}', '${{ inputs.image }}', '${{ github.event.inputs.image }}']) {
    const benign = { [`${WF}ship.yml`]: REUSABLE, [`${WF}pr.yml`]: caller(v, 'workflow_dispatch') };
    assert.deepEqual(forwardedInputs(benign), {}, v);
    assert.deepEqual(scanPipelineProject(benign), [], v);
  }
});

test('[P1-3] forwarding is followed through a composite action, and an issue_comment body counts like a pull request field', () => {
  const files = {
    [`${WF}triage.yml`]: lines(
      'on: issue_comment',
      'jobs:',
      '  t:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: ./.github/actions/outer',
      '        with:',
      '          text: ${{ github.event.comment.body }}',
    ),
    '.github/actions/outer/action.yml': lines(
      'name: outer',
      'inputs:',
      '  text:',
      '    required: true',
      'runs:',
      '  using: composite',
      '  steps:',
      '    - uses: ./.github/actions/inner',
      '      with:',
      '        message: ${{ inputs.text }}',
    ),
    '.github/actions/inner/action.yml': lines(
      'name: inner',
      'inputs:',
      '  message:',
      '    required: true',
      'runs:',
      '  using: composite',
      '  steps:',
      '    - shell: bash',
      '      run: echo ${{ inputs.message }}',
    ),
  };
  // per file, every input is trusted
  for (const [fp, raw] of Object.entries(files)) assert.deepEqual(shellCtx(scanPipeline(fp, raw)), [], fp);
  const r = shellCtx(scanPipelineProject(files));
  assert.equal(r.length, 1);
  assert.equal(r[0].file, '.github/actions/inner/action.yml');
  assert.equal(r[0].inputOrigin, 'github.event.comment.body');
});

test('[P1-3 true positive] a pull_request_target field in a run: block is critical', () => {
  const y = lines(
    'on: pull_request_target',
    'jobs:',
    '  label:',
    '    runs-on: ubuntu-latest',
    '    permissions:',
    '      pull-requests: write',
    '    steps:',
    '      - name: greet',
    '        run: |',
    '          echo "PR: ${{ github.event.pull_request.title }}"',
  );
  const r = shellCtx(scanPipeline(`${WF}label.yml`, y));
  assert.equal(r.length, 1);
  assert.equal(r[0].severity, 'critical');
  assert.equal(r[0].line, 10);
  assert.equal(r[0].inputOriginKind, 'event-field');
  assert.equal(r[0].disposition, 'detected');
  assert.equal(r[0].undetermined, undefined);
  // and through the line rule when the YAML does not parse
  const broken = shellCtx(scanPipeline(`${WF}label.yml`, y + '  : : bad: [\n'));
  assert.equal(broken.length, 1);
  assert.equal(broken[0].severity, 'critical');
});

test('[DET-03] the same event field is read by where it sits: run script, env binding, action payload, display name', () => {
  const at = (place) => lines(
    'on: issues',
    'jobs:',
    '  j:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    ...place,
  );
  const E = '${{ github.event.issue.title }}';
  const run = at([`      - run: echo ${E}`]);
  const env = at(['      - env:', `          TITLE: ${E}`, '        run: echo "$TITLE"']);
  const jobEnv = lines('on: issues', 'env:', `  TITLE: ${E}`, 'jobs:', '  j:', '    runs-on: ubuntu-latest', '    steps:', '      - run: echo "$TITLE"');
  const payload = at(['      - uses: chat/notify-action@0123456789abcdef0123456789abcdef01234567', '        with:', `          payload: '{"text": "${E}"}'`]);
  const name = at([`      - name: Handle ${E}`, '        run: echo handled']);
  for (const suffix of ['', '  : : bad: [\n']) {            // the YAML analyzer, then the line rule
    const tag = suffix ? 'line rule' : 'yaml';
    assert.equal(shellCtx(scanPipeline(`${WF}w.yml`, run + suffix)).length, 1, `run ${tag}`);
    assert.equal(shellCtx(scanPipeline(`${WF}w.yml`, env + suffix)).length, 0, `env ${tag}`);
    assert.equal(shellCtx(scanPipeline(`${WF}w.yml`, jobEnv + suffix)).length, 0, `workflow env ${tag}`);
    assert.equal(shellCtx(scanPipeline(`${WF}w.yml`, payload + suffix)).length, 0, `payload ${tag}`);
    assert.equal(shellCtx(scanPipeline(`${WF}w.yml`, name + suffix)).length, 0, `name ${tag}`);
  }
  // an env binding stops being data when the script evaluates it: the binding is still not the sink, the eval is
  const evald = shellCtx(scanPipeline(`${WF}w.yml`, at(['      - env:', `          TITLE: ${E}`, '        run: eval "$TITLE"'])));
  assert.equal(evald.length, 1);
  assert.match(evald[0].vuln, /later evaluated as code/);
  // the outsider's value in a payload stays open as a question, at info, and is not called a shell
  const open = scanPipeline(`${WF}w.yml`, payload);
  assert.equal(open.length, 1);
  assert.match(open[0].vuln, /passed as data to an action input/);
  assert.equal(open[0].severity, 'info'); assert.equal(open[0].disposition, 'needs-review'); assert.equal(open[0].undetermined, true);
  assert.ok(open[0].missingEvidence.length);
});

test('[DET-03] a real action-input control still fires: an event field in an input the action evaluates as a script', () => {
  const y = (uses, key) => lines(
    'on: issue_comment',
    'jobs:',
    '  j:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    `      - uses: ${uses}`,
    '        with:',
    `          ${key}: |`,
    '            process("${{ github.event.comment.body }}")',
  );
  const gs = scanPipeline(`${WF}w.yml`, y('actions/github-script@v7', 'script'));
  assert.equal(gs.length, 1);
  assert.equal(gs[0].severity, 'critical'); assert.equal(gs[0].cwe, 'CWE-94'); assert.equal(gs[0].disposition, 'detected');
  const inline = scanPipeline(`${WF}w.yml`, y('cloud/cli-action@0123456789abcdef0123456789abcdef01234567', 'inlineScript'));
  assert.equal(inline.length, 1);
  assert.equal(inline[0].severity, 'high'); assert.match(inline[0].vuln, /script input of an action/); assert.equal(inline[0].undetermined, undefined);
  // a trusted input in the same script input is not reported
  const trusted = y('actions/github-script@v7', 'script').replace('on: issue_comment', 'on:\n  workflow_dispatch:\n    inputs:\n      note:\n        type: string').replace('github.event.comment.body', 'inputs.note');
  assert.deepEqual(scanPipeline(`${WF}w.yml`, trusted), []);
});

test('[DET-03] a step\'s display name is a label: the untrusted checkout is located at its ref: parameter', () => {
  const y = lines(
    'on: pull_request_target',
    'jobs:',
    '  b:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - name: Checkout ${{ github.event.pull_request.head.sha }}',
    '        uses: actions/checkout@0123456789abcdef0123456789abcdef01234567',
    '        with:',
    '          fetch-depth: 0',
    '          ref: ${{ github.event.pull_request.head.sha }}',
  );
  const r = scanPipeline(`${WF}w.yml`, y);
  assert.equal(r.length, 1);
  assert.match(r[0].vuln, /checks out untrusted pull request code/);
  assert.equal(r[0].line, 10, 'the ref: line, not the name: line that repeats its text');
  assert.equal(r[0].severity, 'high');
  // the label alone, with a fixed ref, is nothing
  assert.deepEqual(scanPipeline(`${WF}w.yml`, y.replace('ref: ${{ github.event.pull_request.head.sha }}', 'ref: main')), []);
});

test('[P1-3 acceptance, DET-03] token-permission, workflow-wide secret and agent observations are retained as they were', () => {
  const secretScope = lines('on: push', 'env:', '  CACHE_TOKEN: ${{ secrets.CACHE_TOKEN }}', 'jobs:', '  j:', '    runs-on: ubuntu-latest', '    steps:', '      - run: make');
  const s = scanPipeline(`${WF}build.yml`, secretScope).filter((f) => /secret exposed at workflow-wide environment scope/.test(f.vuln));
  assert.equal(s.length, 1); assert.equal(s[0].severity, 'medium');

  const agent = lines('on: issue_comment', 'permissions:', '  contents: write', 'jobs:', '  a:', '    runs-on: ubuntu-latest', '    steps:', '      - uses: anthropics/claude-code-action@v1');
  const a = scanPipeline(`${WF}assistant.yml`, agent).filter((f) => /AI agent with write permissions/.test(f.vuln));
  assert.equal(a.length, 1); assert.equal(a[0].severity, 'medium'); assert.equal(a[0].undetermined, undefined);
  assert.equal(capUndetermined(a), 0, 'a review item with evidence is not a "could not determine" claim');

  const writeAll = lines('on: push', 'permissions: write-all', 'jobs:', '  j:', '    runs-on: ubuntu-latest', '    steps:', '      - run: make');
  const w = scanPipeline(`${WF}w.yml`, writeAll).filter((f) => /write-all/.test(f.vuln));
  assert.equal(w.length, 1); assert.equal(w[0].severity, 'high');
});
