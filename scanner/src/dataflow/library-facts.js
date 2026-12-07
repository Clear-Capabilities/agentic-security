// Library facts: what a language's own built-ins and standard library return, stated once per function and checked by a generated
// test in both directions (test/library-facts.test.js). This first family is the narrowest one that is decidable from the public
// definition of the function alone: THE RESULT IS A NUMBER OR A BOOLEAN (or a digest over a fixed alphabet). Such a result cannot
// carry text an attacker chose, for any kind of sink, whatever the arguments were.
//
// Which functions to state a fact for was read from counts, not from labelled findings: the calls the engine could not resolve that
// most often carried a request value into their result across the pinned public projects (`AGENTIC_SECURITY_CARRIER_LOG`, engine.js).
//
// A fact has a FORM, because a leaf name alone is not a function:
//   bare       `len(x)`          the callee is a plain name the scanned code does not define
//   qualified  `Math.floor(x)`   the callee is exactly this dotted name
//   suffix     `M.objects.get(k)`  the callee ends with this dotted tail, behind at least one more name
//   method     `x.includes(y)`   the callee is a property of some receiver; listed only where every well-known receiver type
//                                gives the same kind of result (`.all()` is NOT listed: a query set's `.all()` returns rows)
// A function the scanned code defines under the same name is never matched (the engine resolves it and uses its own summary).
const F = (language, form, names, returns, library) => names.map((name) => ({ language, form, name, returns, library }));

export const LIBRARY_FACTS = Object.freeze([
  ...F('py', 'bare', ['len', 'bool', 'all', 'any', 'isinstance', 'issubclass', 'callable', 'hasattr', 'id', 'hash', 'ord', 'abs', 'round', 'sum', 'range'], 'scalar', 'Python built-ins'),
  ...F('py', 'method', ['startswith', 'endswith', 'isdigit', 'isalpha', 'isalnum', 'isnumeric', 'isdecimal', 'isspace', 'isupper', 'islower', 'isidentifier', 'issubset', 'issuperset', 'isdisjoint'], 'scalar', 'Python str and set'),
  ...F('py', 'method', ['exists', 'is_file', 'is_dir', 'count', 'total_seconds', 'timestamp', 'is_valid', 'check_password', 'has_perm', 'has_perms'], 'scalar', 'pathlib, datetime, Django forms, auth and query sets'),
  ...F('py', 'method', ['hexdigest'], 'digest', 'hashlib, hmac'),
  ...F('py', 'qualified', ['os.path.exists', 'os.path.isfile', 'os.path.isdir', 'os.path.islink', 'os.path.getsize', 'os.path.getmtime', 'math.floor', 'math.ceil', 'math.sqrt', 'time.time', 'hmac.compare_digest', 'secrets.compare_digest'], 'scalar', 'Python standard library'),
  ...F('js', 'bare', ['isNaN', 'isFinite'], 'scalar', 'ECMAScript globals'),
  ...F('js', 'qualified', ['Math.floor', 'Math.ceil', 'Math.round', 'Math.trunc', 'Math.abs', 'Math.sign', 'Math.sqrt', 'Math.pow', 'Math.min', 'Math.max', 'Math.random',
    'Number.isInteger', 'Number.isSafeInteger', 'Number.isFinite', 'Number.isNaN', 'Array.isArray', 'Date.now', 'Date.parse', 'Object.is', 'Buffer.byteLength', 'Buffer.isBuffer',
    'crypto.timingSafeEqual'], 'scalar', 'ECMAScript and Node.js built-ins'),
  ...F('js', 'method', ['includes', 'startsWith', 'endsWith', 'indexOf', 'lastIndexOf', 'findIndex', 'findLastIndex', 'localeCompare', 'has', 'some', 'every', 'charCodeAt', 'codePointAt',
    'getTime', 'getFullYear', 'getMonth', 'getDate', 'getDay', 'getHours', 'getMinutes', 'getSeconds', 'getMilliseconds', 'getTimezoneOffset', 'test'], 'scalar', 'ECMAScript String, Array, Set, Map, Date, RegExp'),
  // Second family: A LOOKUP BY KEY RETURNS THE STORED RECORD, NOT THE KEY. The argument selects which row comes back; its text is
  // not in the result. (Whether stored data is itself trustworthy is a separate question this fact does not answer: a value another
  // request stored is not followed here, with or without the fact.) `suffix` form: the callee ends with this dotted tail.
  ...F('py', 'bare', ['get_object_or_404', 'get_list_or_404', 'aget_object_or_404', 'aget_list_or_404'], 'record', 'django.shortcuts'),
  ...F('py', 'suffix', ['objects.get', 'objects.aget', 'objects.filter', 'objects.exclude', 'objects.get_or_create', 'query.get', 'query.get_or_404', 'query.filter_by', 'session.get'], 'record', 'Django ORM managers, SQLAlchemy'),
  ...F('js', 'method', ['findUnique', 'findUniqueOrThrow', 'findFirst', 'findFirstOrThrow', 'findMany', 'findOne', 'findOneBy', 'findOneOrFail', 'findOneByOrFail', 'findById', 'findByPk', 'findByIdOrThrow'], 'record', 'Prisma, TypeORM, Mongoose, Sequelize'),
]);

const _index = new Map();
for (const f of LIBRARY_FACTS) _index.set(`${f.language}|${f.form}|${f.name}`, f);

export function factLanguage(file) {
  if (/\.pyi?$/i.test(file || '')) return 'py';
  if (/\.(?:[cm]?[jt]sx?)$/i.test(file || '')) return 'js';
  return null;
}

// `a.b.c`: name characters and dots only, every segment a name (one character class plus a split, so no nested repetition).
const _dottedName = (t) => /^[\w$.]+$/.test(t) && t.split('.').every((seg) => seg !== '' && !/^\d/.test(seg));
// The dotted name of a callee expression and whether it has a receiver; null when it is not a plain name or property chain.
function _calleeText(callee, depth = 0) {
  if (depth > 8 || !callee) return null;
  if (typeof callee === 'string') return _dottedName(callee) ? callee : (callee.includes('.') ? `?.${callee.slice(callee.lastIndexOf('.') + 1)}` : null);
  if (callee.kind === 'ident' && typeof callee.name === 'string') return callee.name;
  if (callee.kind === 'member' && typeof callee.prop === 'string' && /^[A-Za-z_$][\w$]*$/.test(callee.prop)) {
    const base = _calleeText(callee.object, depth + 1);
    return `${base && !base.startsWith('?') ? base : '?'}.${callee.prop}`;
  }
  return null;
}

// The fact for a call's callee in this file's language, or null. `resolved` says the scanned code defines the callee.
export function libraryFactFor(callee, file, resolved = false) {
  if (resolved) return null;
  const language = factLanguage(file);
  if (!language) return null;
  const text = _calleeText(callee);
  if (!text) return null;
  if (!text.includes('.')) return _index.get(`${language}|bare|${text}`) || null;
  const q = _index.get(`${language}|qualified|${text}`);
  if (q) return q;
  const segs = text.split('.');
  if (segs.length >= 3) { const sfx = _index.get(`${language}|suffix|${segs.slice(-2).join('.')}`); if (sfx) return sfx; }
  return _index.get(`${language}|method|${segs[segs.length - 1]}`) || null;
}
