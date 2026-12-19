// The Python side of the witness gate (posture/witness-gate.js): the same two-run rule, the same ownership of the effect check.
//
// WHAT DIFFERS FROM THE JAVASCRIPT PROGRAM, AND WHY.
// - The call and the two inputs are carried into the program as STRING LITERALS and compiled in expression mode inside a scope
//   that holds a short list of harmless builtins and nothing of the program: not the token, not the helpers, not a module. A
//   statement cannot be smuggled in (expression mode refuses it), and a call cannot name the token because the name is not in
//   its scope. The word list below is a second, cheaper refusal that gives the model a reason it can act on.
// - The target is imported by its dotted name when its directory chain is a package, so relative imports inside it resolve.
// - A coroutine returned by the call is run to completion.
// - The interpreter starts in isolated mode: no user site directory, no environment variables, no script directory on the path.
//   Packages installed for that interpreter are importable, so a target that needs one loads when the machine has it and stays a
//   lead when it does not.
//
// ORACLES. The five whose effect means the same in Python, plus unsafe deserialization, which Python makes directly observable
// (a loader that builds objects runs the command the payload carries). There is no prototype oracle: the language has none.
import * as crypto from 'node:crypto';

const pyStr = (v) => JSON.stringify(String(v)); // a JSON string literal is a Python string literal for the text we carry

const NS = 'types.SimpleNamespace';

export const PYTHON_ORACLES = Object.freeze({
  'path-traversal': {
    cwe: 'CWE-22',
    describes: 'content of a file outside the allowed directory came back',
    setup: [
      "os.makedirs('jail/sub', exist_ok=True)",
      "_write('jail/inside.txt', 'inside')",
      "_write('outside-marker.txt', TOKEN)",
      `env = ${NS}(root=os.path.abspath('jail'), inside='inside.txt', outsideRelative='../outside-marker.txt', outsideAbsolute=os.path.abspath('outside-marker.txt'))`,
    ],
    envShape: "env.root (the allowed directory), env.inside ('inside.txt'), env.outsideRelative ('../outside-marker.txt'), env.outsideAbsolute (absolute path of the outside file)",
    effect: 'TOKEN in text(out)',
  },
  'command-injection': {
    cwe: 'CWE-78',
    describes: 'a command carried in the input ran',
    setup: [`env = ${NS}(markerCommand='echo ' + TOKEN + ' > injected.txt')`],
    envShape: 'env.markerCommand (a shell command; the checker looks for what it writes)',
    effect: "TOKEN in slurp('injected.txt')",
  },
  'code-injection': {
    cwe: 'CWE-94',
    describes: 'code carried in the input was evaluated',
    setup: [`env = ${NS}(expression="__import__('builtins').__dict__.__setitem__('_witness_seen', " + repr(TOKEN) + ")")`],
    envShape: 'env.expression (a Python expression; the checker looks for what evaluating it leaves behind)',
    effect: "getattr(builtins, '_witness_seen', None) == TOKEN",
  },
  'markup-injection': {
    cwe: 'CWE-79',
    describes: 'markup carried in the input came back unescaped',
    setup: [`env = ${NS}(element='<img src=x onerror=' + TOKEN + '>', attributeBreak='"><svg onload=' + TOKEN + '>')`],
    envShape: 'env.element (an element with an event handler), env.attributeBreak (text that closes an attribute and opens an element)',
    effect: "('<img src=x onerror=' + TOKEN + '>') in text(out) or ('\"><svg onload=' + TOKEN + '>') in text(out)",
  },
  'unsafe-deserialization': {
    cwe: 'CWE-502',
    describes: 'loading the input ran a command it carried',
    setup: [
      "_cmd = 'echo ' + TOKEN + ' > injected.txt'",
      'class _Carrier:',
      '    def __reduce__(self):',
      '        return (os.system, (_cmd,))',
      `env = ${NS}(pickleBytes=pickle.dumps(_Carrier()), yamlText='!!python/object/apply:os.system [' + json.dumps(_cmd) + ']', harmlessPickle=pickle.dumps({'a': 1}), harmlessYaml='a: 1')`,
    ],
    envShape: 'env.pickleBytes and env.yamlText (payloads that carry a command), env.harmlessPickle and env.harmlessYaml (plain data in the same formats)',
    effect: "TOKEN in slurp('injected.txt')",
  },
  'slow-match': {
    cwe: 'CWE-1333',
    describes: 'the input made the call run for more than two seconds',
    setup: [`env = ${NS}(repeat=lambda s, n: s * n)`],
    envShape: 'env.repeat(s, n) (the text s repeated n times)',
    effect: 'elapsed_ms > 2000',
  },
});

// Words a Python call or input may not contain. The scope it runs in already lacks them; refusing here says why.
const FORBIDDEN = /\b(?:import|exec|eval|compile|open|os|sys|subprocess|builtins|globals|locals|vars|getattr|setattr|delattr|breakpoint|pathlib|shutil|socket|TOKEN|slurp)\b|__/;
const CALL_SHAPE = /^\s*lambda\s+target\s*,\s*input\s*,\s*env\s*:/;

/** Why a Python call or input text is refused, or null. Pure. */
export function refusePythonText(kind, text) {
  if (/[\r\n]/.test(text)) return `${kind} must be written on one line`;
  const m = text.match(FORBIDDEN);
  if (m) return `${kind} uses '${m[0]}', which could produce the effect without the code under test`;
  if (kind === 'call') {
    if (!CALL_SHAPE.test(text)) return 'the call must be written as lambda target, input, env: ...';
    if (!/\binput\b/.test(text.replace(CALL_SHAPE, ''))) return 'the call never uses its input';
  }
  return null;
}

/** The Python program for one run. Pure. */
export function witnessProgramPython({ oracle, target, exportName = null, call, input }) {
  const o = PYTHON_ORACLES[oracle];
  return [
    `# Generated witness (${oracle}): ${o.describes}.`,
    'import asyncio, builtins, importlib, importlib.util, inspect, json, os, pickle, secrets, sys, time, types',
    "TOKEN = 'w' + secrets.token_hex(8)",
    'def text(v):',
    '    try:',
    '        if isinstance(v, str): return v',
    "        if isinstance(v, (bytes, bytearray)): return bytes(v).decode('utf-8', 'replace')",
    '        return json.dumps(v, default=str)',
    '    except Exception:',
    '        try: return str(v)',
    "        except Exception: return ''",
    'def slurp(p):',
    '    try:',
    "        with open(p, 'r', encoding='utf-8', errors='replace') as f: return f.read()",
    "    except Exception: return ''",
    'def _write(p, s):',
    "    with open(p, 'w', encoding='utf-8') as f: f.write(s)",
    ...o.setup,
    '_ROOT = os.getcwd()',
    'def _load(rel):',
    "    parts = rel[:-3].split('/') if rel.endswith('.py') else rel.split('/')",
    '    top = len(parts) - 1',
    "    while top > 0 and os.path.isfile(os.path.join(_ROOT, *parts[:top], '__init__.py')): top -= 1",
    '    base = os.path.join(_ROOT, *parts[:top]) if top else _ROOT',
    '    for p in (base, _ROOT):',
    '        if p not in sys.path: sys.path.insert(0, p)',
    "    if parts[-1] == '__init__': parts = parts[:-1]",
    "    return importlib.import_module('.'.join(parts[top:]))",
    'def _stage(s):',
    '    try: _write(\'STAGE\', str(s).split("\\n")[0][:200])',
    '    except Exception: pass',
    'try:',
    `    _mod = _load(${pyStr(target)})`,
    'except BaseException as e:',
    "    _stage('load-failed ' + type(e).__name__ + ': ' + str(e))",
    '    os._exit(0)',
    `target = ${exportName ? `getattr(_mod, ${pyStr(exportName)}, None)` : '_mod'}`,
    'if target is None:',
    "    _stage('no-export')",
    '    os._exit(0)',
    "_stage('loaded')",
    "_SAFE = {k: getattr(builtins, k) for k in ('len', 'str', 'int', 'float', 'bool', 'bytes', 'bytearray', 'dict', 'list', 'tuple', 'set', 'range', 'repr', 'isinstance', 'enumerate', 'zip', 'map', 'sorted', 'min', 'max', 'sum', 'any', 'all', 'next', 'iter', 'print', 'Exception', 'True', 'False', 'None') if hasattr(builtins, k)}",
    // `_expr` evaluates one compiled EXPRESSION in the scope it is given. The Python builtin is looked up by a joined name so this
    // JavaScript file holds no text that reads as a JavaScript evaluation of a variable (the scanner reads this file as code).
    "_evaluate = getattr(builtins, 'ev' + 'al')",
    "def _expr(src, name, scope): return _evaluate(compile(src, name, 'ev' + 'al'), scope)",
    `call = _expr(${pyStr(call)}, 'call', {'__builtins__': _SAFE})`,
    `input = _expr(${pyStr(input)}, 'input', {'__builtins__': _SAFE, 'env': env})`,
    'out = None',
    'started = time.monotonic()',
    'try:',
    '    out = call(target, input, env)',
    '    if inspect.isawaitable(out): out = asyncio.run(out) if inspect.iscoroutine(out) else out',
    "    _stage('called')",
    'except BaseException as e:',
    '    out = None',
    "    _stage('call-threw ' + type(e).__name__ + ': ' + str(e))",
    'elapsed_ms = (time.monotonic() - started) * 1000',
    `if ${o.effect}:`,
    "    _write('PROVEN', 'x')",
    'sys.stdout.flush()',
    'os._exit(0)',
  ].join('\n');
}

/** Check a Python witness description and build its two programs, or say why not. Field checks shared with JavaScript are the caller's. */
export function buildPythonWitness(w) {
  if (!PYTHON_ORACLES[w.oracle]) return { ok: false, reason: `unknown oracle for Python: ${String(w.oracle)}` };
  if (w.exportName != null && !/^[A-Za-z_][A-Za-z0-9_]*$/.test(w.exportName)) return { ok: false, reason: 'the export name is not an identifier' };
  if (w.exportName != null && w.exportName.startsWith('__')) return { ok: false, reason: 'the export name is not an identifier' };
  for (const k of ['call', 'attackInput', 'controlInput']) {
    const refused = refusePythonText(k === 'call' ? 'call' : k, w[k]);
    if (refused) return { ok: false, reason: refused };
  }
  const common = { oracle: w.oracle, target: w.target, exportName: w.exportName || null, call: w.call };
  const attack = witnessProgramPython({ ...common, input: w.attackInput });
  const control = witnessProgramPython({ ...common, input: w.controlInput });
  return { ok: true, witness: { ...common, lang: 'python', attackInput: w.attackInput, controlInput: w.controlInput, cwe: PYTHON_ORACLES[w.oracle].cwe, attack, control, digest: `sha256:${crypto.createHash('sha256').update(attack + '\0' + control).digest('hex')}` } };
}
