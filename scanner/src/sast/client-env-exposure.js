// The whole process environment handed to a client bundle (CWE-200).
//
// A bundler's environment or define plugin inlines the values it is given into the JavaScript a browser downloads. Giving it the
// whole environment object ships every variable of the build machine: database URLs, signing keys, cloud credentials. What makes
// this decidable from the call alone is that the argument is the environment object itself (or a spread or a serialisation of it),
// not a list of names: a list (`new EnvironmentPlugin(['NODE_ENV'])`), a single variable (`process.env.API_URL`) or a filtered
// object built by a function are left alone.
import { blankComments } from './_comment-strip.js';

const JS = /\.(?:[cm]?js|jsx|ts|tsx)$/i;
const ENV = 'process\\s*\\.\\s*env';
// `new webpack.EnvironmentPlugin(process.env)` or `(...process.env)` or `({ ...process.env })`
const ENV_PLUGIN = new RegExp(`\\bEnvironmentPlugin\\s*\\(\\s*(?:\\{\\s*)?(?:\\.\\.\\.\\s*)?${ENV}\\s*[,)}]`, 'g');
// `'process.env': JSON.stringify(process.env)` or `'process.env': process.env` in a define map
const DEFINE_WHOLE = new RegExp(`['"\`]process\\.env['"\`]\\s*:\\s*(?:JSON\\s*\\.\\s*stringify\\s*\\(\\s*)?${ENV}\\s*[,)}\\n]`, 'g');
const DEFINE_CONTEXT = /\bDefinePlugin\s*\(|\bdefine\s*:\s*\{|\bdefineConfig\s*\(/;

const lineOf = (text, idx) => text.slice(0, idx).split('\n').length;

export function scanClientEnvExposure(fp, raw) {
  if (!JS.test(fp) || !raw || raw.length > 500_000 || !/process\s*\.\s*env/.test(raw)) return [];
  const code = blankComments(raw);
  const out = []; const seen = new Set();
  const add = (idx, how) => {
    const line = lineOf(raw, idx);
    if (seen.has(line)) return; seen.add(line);
    out.push({
      id: `client-env-exposure:${fp}:${line}`, file: fp, line,
      vuln: 'Whole process environment inlined into a client bundle',
      severity: 'high', cwe: 'CWE-200', family: 'secret-exposure', parser: 'CLIENT-ENV-EXPOSURE', confidence: 0.85,
      snippet: (raw.split('\n')[line - 1] || '').trim().slice(0, 200),
      description: `${how} receives the whole environment object, so every variable set where the bundle is built (credentials included) is written into JavaScript that browsers download.`,
      remediation: 'Pass only the names the client code needs: a list of variable names, or an object built from an explicit allowlist. Keep credentials out of client builds altogether.',
    });
  };
  for (const m of code.matchAll(ENV_PLUGIN)) add(m.index, 'The bundler environment plugin');
  if (DEFINE_CONTEXT.test(code)) for (const m of code.matchAll(DEFINE_WHOLE)) add(m.index, 'The bundler define map');
  return out;
}
