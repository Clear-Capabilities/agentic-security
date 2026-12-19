//
// Checklists: what to ask of a function, chosen by what the function does.
//
// WHY THIS EXISTS. Asked "is there a vulnerability here", a reader raises whatever looks unusual, and on the development split
// most of what it raised on the right lines was a different issue from the real one. A question that names the property at stake
// ("can the joined path leave the root when the segment is absolute") is one a reader can answer from the text in front of it.
//
// HOW A CHECKLIST IS CHOSEN. From the surface map's families for the unit (surface.js): the operations the unit's own text
// performs. Never from a finding, an advisory, a benchmark label, or the name of a package. Every question states a general
// property of a class of operation; a test holds that no entry names a package, an advisory or a benchmark entry.
//
// The questions are conditions to test, not conclusions. A function that touches paths is not thereby suspect; the question says
// what would have to be true for it to be wrong.

/** At most this many families' questions go into one prompt: the strongest first, so a long function is not buried in questions. */
export const MAX_CONCERN_FAMILIES = 4;

export const CHECKLISTS = Object.freeze({
  entry: Object.freeze([
    'Which values here come from outside (a request, a message, an argument, a file)? Is each one checked for type and range before it is used, or is it trusted because of where it came from?',
    'Is a value read from one part of the input (a header, a query field) allowed to override a decision made from another?',
  ]),
  authz: Object.freeze([
    'Is the check made for THIS object and THIS caller, or only that some caller is signed in? Can an identifier in the input name an object the caller does not own?',
    'Is there a path through this function (an early return, a default branch, an error handler, an alternate method or content type) that reaches the effect without passing the check?',
    'Is a secret, token or signature compared in full and in constant time, and is its absence, emptiness or a wrong algorithm treated as failure?',
  ]),
  path: Object.freeze([
    'Can the resulting path leave the intended root: through "..", an absolute segment, a drive or scheme prefix, an encoded separator, a symbolic link, or a check made before normalisation?',
    'Is the containment check made on the final resolved path, with a separator after the root so a sibling directory with the same prefix does not pass?',
  ]),
  url: Object.freeze([
    'Is the destination decided by input? Can it name an internal address, another scheme, or a host that only looks like the allowed one (user-info, a trailing dot, a subdomain prefix, different parsing by the checker and the client)?',
    'After a redirect or a second resolution, is the destination checked again, and are credentials or headers kept from following it to another host?',
  ]),
  exec: Object.freeze([
    'Does input reach a command, a code evaluator, a module loader or a deserializer? Can it add an argument, an option, a second command or a type the caller did not intend?',
    'Is the argument passed as a separate element rather than joined into a string, and can a value beginning with "-" be read as an option?',
  ]),
  parse: Object.freeze([
    'What does this parser, decoder or escaper do with input it does not expect: an unclosed or nested construct, a mixed-case or encoded form, a null byte, a character outside the set it escapes? Does the unexpected case fall through as trusted?',
    'Is the value escaped for the context it lands in (markup text, an attribute, a URL, a script, a style), and is the check applied to the same form of the value that is later used?',
    'Can a crafted input make a pattern or a loop take time that grows much faster than its length (nested or overlapping repetition, repeated rescanning from each position)?',
  ]),
  merge: Object.freeze([
    'Can a key from input be "__proto__", "constructor" or "prototype", or a path that walks to one, so that the write lands on a shared object?',
    'Does copying input onto an object let the caller set a field it should not control (a role, an owner, an internal flag)?',
  ]),
  crypto: Object.freeze([
    'Is a value that must be unpredictable (a token, a key, a nonce, a reset code) taken from a general-purpose random source, derived from guessable material, or reused?',
    'Is ciphertext or a signature verified before it is used, with the algorithm fixed by the code and not chosen by the input?',
  ]),
  query: Object.freeze([
    'Is any part of the query text (a value, a field name, a sort key, an operator) built from input instead of bound as a parameter? Can input supply an object where a scalar was expected?',
    'Is the query limited to the rows the caller may see, on every branch?',
  ]),
  limits: Object.freeze([
    'Is there an input size, count, depth or number of repetitions that this function accepts without a bound, so that memory, time or recursion grows with what the caller sends?',
    'Is the limit checked before the work is done and on the decoded size, and can a length field in the input disagree with the data that follows?',
  ]),
});

/**
 * The questions for a unit, from its families in the order the surface map gave them (strongest first). Returns lines ready for a
 * prompt; an empty list when the unit touches no family.
 */
export function concernsFor(families, { maxFamilies = MAX_CONCERN_FAMILIES } = {}) {
  const out = [];
  for (const f of (Array.isArray(families) ? families : []).filter((k) => Object.hasOwn(CHECKLISTS, k)).slice(0, maxFamilies)) {
    for (const q of CHECKLISTS[f]) out.push(`- ${q}`);
  }
  return out;
}
