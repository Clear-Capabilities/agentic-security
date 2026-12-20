// Haskell crypto, randomness, resource, XML and sensitive-logging rules (HS-004).
//
// Structural, API-aware rules over the Haskell IR. Every callee is the IMPORT-QUALIFIED name the IR
// resolved (`Crypto.Hash.hashWith`), so an unrelated user function with the same bare name never
// matches. A rule fires only for the API behaviour it describes:
//
//   - a generic `decode`, `read`, `random` or `hash` identifier is NOT evidence of anything;
//   - a randomness call is a finding only when its result is BOUND to something security-shaped;
//   - a hash is a password-storage finding only when a password-shaped value is hashed with a fast hash;
//   - CWE-502 is not claimed: no modelled Haskell API here executes code on decode, and `read`/`readMaybe`
//     are parsers, not code execution (the modelled boundaries are listed in `BOUNDARIES`);
//   - type-directed selection (`hash x :: Digest MD5`) is NOT resolved: it is disclosed, never guessed.
//
// Nothing here executes code, evaluates a type, or reads a path outside the files it is handed.

import { buildHaskellIR } from './haskell-ir.js';
import { describeFailure } from './failure-record.js';
import { HS_LOG_SINKS, HS_MODEL_VERSION, sourceInfo } from './haskell-models.js';
import { codeOfLine } from './haskell-comments.js';
import { parseSyntax } from './haskell-syntax.js';
import { preprocessForSyntaxInfo } from './haskell-parser.js';

export const HS_RULES_VERSION = 'haskell-security-rules/1';

export const RULES = Object.freeze({
  'hs-weak-hash': { cwe: 'CWE-328', severity: 'medium', family: 'weak-hash', vuln: 'Weak hash function (MD5/SHA-1)', remediation: 'Use SHA-256 or stronger (or BLAKE2) for integrity; use a password KDF for secrets.' },
  'hs-fast-password-hash': { cwe: 'CWE-916', severity: 'high', family: 'password-hashing', vuln: 'Password hashed with a fast general-purpose hash', remediation: 'Hash passwords with a memory-hard or iterated KDF (Argon2id, scrypt, bcrypt, PBKDF2 with a high iteration count) and a per-user salt.' },
  'hs-pbkdf2-low-iterations': { cwe: 'CWE-916', severity: 'medium', family: 'password-hashing', vuln: 'PBKDF2 with too few iterations', remediation: 'Use at least 600000 iterations for PBKDF2-HMAC-SHA256 (OWASP), or prefer Argon2id.' },
  'hs-weak-cipher': { cwe: 'CWE-327', severity: 'high', family: 'weak-crypto', vuln: 'Broken or obsolete cipher', remediation: 'Use AES-GCM or ChaCha20-Poly1305 (an AEAD).' },
  'hs-ecb-mode': { cwe: 'CWE-327', severity: 'high', family: 'weak-crypto', vuln: 'ECB block cipher mode', remediation: 'ECB leaks plaintext structure. Use an AEAD mode (AES-GCM) with a fresh nonce.' },
  'hs-static-iv': { cwe: 'CWE-329', severity: 'high', family: 'weak-crypto', vuln: 'Static IV or nonce', remediation: 'Generate a fresh random IV/nonce per message with `getRandomBytes`; never reuse one with the same key.' },
  'hs-predictable-random': { cwe: 'CWE-338', severity: 'high', family: 'weak-randomness', vuln: 'Predictable random number generator used for a security value', remediation: 'Use `Crypto.Random.getRandomBytes` or `System.Entropy.getEntropy` (OS CSPRNG). `System.Random` is a deterministic PRNG.' },
  'hs-unbounded-request-body': { cwe: 'CWE-770', severity: 'medium', family: 'resource-exhaustion', vuln: 'Request body read without a size limit', remediation: 'Apply `requestSizeLimitMiddleware` (wai-extra) or read a bounded number of chunks with `getRequestBodyChunk`.' },
  'hs-xml-entity-substitution': { cwe: 'CWE-611', severity: 'medium', family: 'xxe', vuln: 'XML parser configured to substitute DTD entities', remediation: 'Disable DTD entity substitution (`withSubstDTDEntities no`) for untrusted XML.' },
  'hs-sensitive-logging': { cwe: 'CWE-532', severity: 'high', family: 'sensitive-logging', vuln: 'Sensitive value written to a log or trace', remediation: 'Do not log credentials or secrets. Log an identifier, or redact the value before it reaches the logger.' },
  'hs-insecure-cookie': { cwe: 'CWE-1004', severity: 'medium', family: 'cookie-attributes', vuln: 'Session cookie without HttpOnly or Secure', remediation: 'Set `setCookieHttpOnly = True`, `setCookieSecure = True` and `setCookieSameSite = Just sameSiteStrict` (or Lax) on a session or token cookie.' },
  'hs-unbounded-input-read': { cwe: 'CWE-770', severity: 'medium', family: 'resource-exhaustion', vuln: 'Whole input read into memory without a size limit', remediation: 'Bound the read (`BL.take n`, `hGetSome`, a request-size limit) before the data is consumed.' },
  'hs-unbounded-decompression': { cwe: 'CWE-770', severity: 'medium', family: 'resource-exhaustion', vuln: 'Decompression of caller-supplied bytes without a size limit', remediation: 'Bound the input (reject a body over a limit) and bound the output (read the decompressed stream up to a cap, or set the decoder\'s window and buffer limits) before using the result.' },
  'hs-raw-html-insertion': { cwe: 'CWE-79', severity: 'medium', family: 'xss', vuln: 'Stored text inserted into a page without escaping', remediation: 'Render stored text with `toHtml` (blaze) or `toHtml` (lucid), which escape it; use the pre-escaped insertion only for markup the program built itself.' },
  'hs-dotdot-filter-split-path': { cwe: 'CWE-22', severity: 'medium', family: 'path-traversal', vuln: 'Parent-directory check compares splitPath pieces with ".."', remediation: 'Split the path with `splitDirectories`, which drops the separators, or compare each piece with `equalFilePath piece ".."` (or strip the separator with `dropTrailingPathSeparator` first). Then confirm the joined result stays inside the intended directory.' },
  'hs-narrow-product-allocation': { cwe: 'CWE-190', severity: 'medium', family: 'integer-overflow', vuln: 'Allocation size multiplied in a narrow integer type before it is widened', remediation: 'Widen each factor before multiplying (`fromIntegral w * fromIntegral h`), and reject dimensions whose product exceeds a stated limit before allocating.' },
  'hs-unbounded-allocation': { cwe: 'CWE-770', severity: 'medium', family: 'resource-exhaustion', vuln: 'Allocation sized by parsed caller text without an upper bound', remediation: 'Clamp the size (`min limit n`) before allocating.' },
  'hs-partial-function-on-input': { cwe: 'CWE-248', severity: 'low', family: 'unhandled-exception', vuln: 'Partial function applied to caller-supplied text', remediation: 'Use the total variant (`readMaybe`, `listToMaybe`, pattern matching) and handle the failure.' },
  'hs-tls-validation-disabled': { cwe: 'CWE-295', severity: 'high', family: 'tls-validation', vuln: 'TLS certificate validation is disabled', remediation: 'Do not disable certificate validation. Use the default settings (`tlsManagerSettings`, `TLSSettingsSimple False False False`, `VerifyPeer`) and, for a private certificate authority, add that authority to the trust store instead.' },
  'hs-hardcoded-secret': { cwe: 'CWE-798', severity: 'high', family: 'hardcoded-credentials', vuln: 'Signing or encryption secret written in the source', remediation: 'Read the secret from the environment or a secret store at start-up, and rotate the one that was committed: it is now in the repository history.' },
  'hs-unsafe-io-boundary': { cwe: 'CWE-676', severity: 'low', family: 'unsafe-boundary', vuln: 'Unsafe IO / coercion boundary', remediation: 'Confine `unsafePerformIO`/`unsafeCoerce` to audited, well-tested wrappers.' },
});

// Modelled boundaries and what each does and does NOT claim. Reported verbatim on the finding.
export const BOUNDARIES = Object.freeze({
  unsafePerformIO: 'Runs an IO action as a pure value. Modelled as a code-quality/safety boundary only; no vulnerability class (including CWE-502) is claimed.',
  unsafeInterleaveIO: 'Defers an IO action until demanded. Modelled as a boundary only.',
  unsafeDupablePerformIO: 'Like unsafePerformIO without the thunk lock. Modelled as a boundary only.',
  unsafeCoerce: 'Reinterprets a value as another type without a check. Modelled as a boundary only.',
});

const WEAK_HASH_CALLS = new Set(['Crypto.Hash.MD5.hash', 'Crypto.Hash.MD5.hashlazy', 'Crypto.Hash.SHA1.hash', 'Crypto.Hash.SHA1.hashlazy', 'Data.Digest.Pure.MD5.md5', 'Data.Digest.Pure.MD5.md5DigestBytes', 'Data.Digest.Pure.SHA.sha1', 'Data.Digest.Pure.SHA.sha1Incremental']);
const WEAK_ALGO_CONS = new Set(['MD5', 'MD4', 'MD2', 'SHA1']);
// Partial list functions that are total on a list with at least one element (see nonEmptyList), and the length calls a size test may name.
const NONEMPTY_TOTAL = /(?:^|\.)(?:head|last|init|tail|maximum|minimum|foldr1|foldl1|maximumBy|minimumBy|cycle)$/;
const LENGTH_CALL = /(?:^|\.)(?:length|genericLength|size)$/;
const COND_COMBINATOR = /(?:^|\.)(?:when|unless|guard)$/;
const ANY_HASH_CALLS = new Set([...WEAK_HASH_CALLS, 'Crypto.Hash.hash', 'Crypto.Hash.hashlazy', 'Crypto.Hash.hashWith', 'Crypto.Hash.SHA256.hash', 'Crypto.Hash.SHA256.hashlazy', 'Crypto.Hash.SHA512.hash', 'Crypto.Hash.SHA512.hashlazy', 'Data.Digest.Pure.SHA.sha256', 'Data.Digest.Pure.SHA.sha512']);
const WEAK_CIPHER_MODULES = new Set(['Crypto.Cipher.DES', 'Crypto.Cipher.RC4', 'Crypto.Cipher.RC2', 'Crypto.Cipher.Blowfish']);
const ECB_CALLS = new Set(['Crypto.Cipher.Types.ecbEncrypt', 'Crypto.Cipher.Types.ecbDecrypt']);
const IV_CALLS = new Set(['Crypto.Cipher.Types.makeIV', 'Crypto.Cipher.ChaChaPoly1305.nonce12', 'Crypto.Cipher.ChaChaPoly1305.nonce8']);
const RANDOM_CALLS = new Set(['System.Random.randomRIO', 'System.Random.randomIO', 'System.Random.newStdGen', 'System.Random.getStdGen', 'System.Random.mkStdGen', 'System.Random.randomR', 'System.Random.random', 'System.Random.randoms', 'System.Random.randomRs', 'System.Random.getStdRandom', 'System.Random.uniformR', 'System.Random.uniform', 'System.Random.initStdGen',
  // mwc-random is a statistical generator (multiply-with-carry); `createSystemRandom` only seeds it from the OS, its output is not a CSPRNG
  'System.Random.MWC.uniformR', 'System.Random.MWC.uniform', 'System.Random.MWC.uniformRM', 'System.Random.MWC.uniformM', 'System.Random.MWC.createSystemRandom', 'System.Random.MWC.create', 'System.Random.MWC.initialize', 'System.Random.MWC.withSystemRandom', 'System.Random.MWC.withSystemRandomST',
  // splitmix is the pure generator behind random
  'System.Random.SplitMix.nextWord64', 'System.Random.SplitMix.nextInt', 'System.Random.SplitMix.nextDouble', 'System.Random.SplitMix.mkSMGen', 'System.Random.SplitMix.newSMGen', 'System.Random.SplitMix.initSMGen']);
const BODY_CALLS = new Set(['Network.Wai.strictRequestBody', 'Network.Wai.lazyRequestBody', 'Web.Scotty.body', 'Web.Scotty.Trans.body', 'Network.Wai.Conduit.sourceRequestBody']);
const SOCKET_READS = new Set(['Network.Socket.ByteString.recv', 'Network.Socket.ByteString.recvFrom', 'Network.Socket.ByteString.Lazy.recv']);
const SET_COOKIE_HEADER = new Set(['Network.HTTP.Types.Header.hSetCookie', 'Network.HTTP.Types.hSetCookie']);
const REQUEST_LENGTH = new Set(['Network.Wai.requestBodyLength']);
const RELATIONAL = new Set(['<', '<=', '>', '>=']);
const RAW_HTML = new Set(['Text.Blaze.Html.preEscapedToHtml', 'Text.Blaze.preEscapedToHtml', 'Text.Blaze.Html5.preEscapedToHtml', 'Text.Blaze.Internal.preEscapedText', 'Text.Blaze.Internal.preEscapedString', 'Text.Blaze.Internal.preEscapedLazyText', 'Text.Blaze.Html.preEscapedText', 'Text.Blaze.Html5.preEscapedText', 'Text.Blaze.Html.preEscapedString', 'Text.Blaze.Html5.preEscapedString', 'Text.Blaze.Html.preEscapedToMarkup', 'Text.Blaze.preEscapedToMarkup', 'Text.Blaze.Html5.preEscapedToMarkup', 'Lucid.toHtmlRaw', 'Lucid.Base.toHtmlRaw', 'Text.Blaze.Internal.unsafeByteString', 'Text.Blaze.Html.unsafeByteString', 'Text.Blaze.Html5.unsafeByteString']);
const PBKDF2_CALLS = new Set(['Crypto.KDF.PBKDF2.generate', 'Crypto.KDF.PBKDF2.fastPBKDF2_SHA1', 'Crypto.KDF.PBKDF2.fastPBKDF2_SHA256', 'Crypto.KDF.PBKDF2.fastPBKDF2_SHA512']);
// The HMACs a written-out PBKDF2 may be built on (SHA 1.6.4.4: `hmacSha256 :: ByteString -> ByteString -> Digest SHA256State`, lazy bytes;
// crypton/cryptonite `Crypto.MAC.HMAC.hmac`), and the names of Prelude's `iterate` the resolver records.
const HMAC_CALLS = new Set(['Data.Digest.Pure.SHA.hmacSha224', 'Data.Digest.Pure.SHA.hmacSha256', 'Data.Digest.Pure.SHA.hmacSha384', 'Data.Digest.Pure.SHA.hmacSha512', 'Crypto.MAC.HMAC.hmac']);
const ITERATE_CALLS = new Set(['iterate', 'Prelude.iterate', 'Data.List.iterate']);
const STRONG_KDF = /^(?:Crypto\.KDF\.BCrypt\.|Crypto\.Argon2\.|Crypto\.Scrypt\.|Crypto\.KDF\.Scrypt\.|Crypto\.PasswordStore\.|Crypto\.BCrypt\.)/;
const UNSAFE_CALLS = { 'System.IO.Unsafe.unsafePerformIO': 'unsafePerformIO', 'System.IO.Unsafe.unsafeInterleaveIO': 'unsafeInterleaveIO', 'System.IO.Unsafe.unsafeDupablePerformIO': 'unsafeDupablePerformIO', 'Unsafe.Coerce.unsafeCoerce': 'unsafeCoerce' };

// TLS: the first field of TLSSettingsSimple (Network.Connection) is settingDisableCertificateValidation, and `VerifyNone` (OpenSSL.Session) skips peer verification.
// The IR keeps a constructor's name in `hs.con` but not the module it came from, so a constructor counts only in a file that imports the module defining it.
// Calls whose argument is a key or signing secret.
const SECRET_KEY_CALLS = new Set(['Web.JWT.hmacSecret', 'Web.JWT.secret', 'Servant.Auth.Server.fromSecret', 'Web.ClientSession.initKey']);
const isTrueLit = (e) => !!e && ((e.kind === 'literal' && /^true$/i.test(String(e.value))) || (e.kind === 'ident' && /(?:^|\.)True$/.test(e.name || '')));
const TIME_SOURCES = new Set(['Data.Time.Clock.POSIX.getPOSIXTime', 'Data.Time.Clock.getCurrentTime', 'System.CPUTime.getCPUTime']);
// A salt is deliberately absent: it must be unique, not unpredictable or secret (it is stored beside the hash), so a non-cryptographic generator
// producing one is not a weakness the way it is for a token, nonce or key.
// (`newKey`, `generateApiKey`, `mkKey`: a function that MAKES a key is security-shaped; `key` alone is not, it names map keys too)
const SECURITY_FN_SUBSTR = /(?:token|nonce|secret|otp|csrf|session|apikey|resetcode|passcode|verification|(?:new|gen|generate|make|mk|create|issue|mint|fresh)_?(?:api_?)?key)/i;
// Short credential words that would over-match as substrings (`spin`, `mapping`, `keyboard`): matched as whole camelCase / snake_case words.
const SECURITY_WORDS = new Set(['pin', 'password', 'passwd', 'credential', 'credentials']);
const SECURITY_FN = { test: (name) => SECURITY_FN_SUBSTR.test(name) || String(name).replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().split(/[^a-z0-9]+/).some((w) => SECURITY_WORDS.has(w)) };
const INPUT_READS = new Set(['Prelude.getContents', 'System.IO.getContents', 'System.IO.hGetContents', 'Data.ByteString.getContents', 'Data.ByteString.hGetContents', 'Data.ByteString.Char8.getContents', 'Data.ByteString.Char8.hGetContents', 'Data.ByteString.Lazy.getContents', 'Data.ByteString.Lazy.hGetContents', 'Data.ByteString.Lazy.Char8.getContents', 'Data.ByteString.Lazy.Char8.hGetContents', 'Data.Text.IO.getContents', 'Data.Text.IO.hGetContents', 'Data.Text.Lazy.IO.getContents', 'Data.Text.Lazy.IO.hGetContents']);
const BOUNDING = /(?:^|\.)(?:take|takeE|isolate|hGetSome|hGet|splitAt|limit|limitedRead)$/;
// Source provenances (haskell-models.js) that mean "the HTTP client supplied this text": a read with one of these inside a function makes the
// value caller-supplied for the partial-function, allocation and bounding rules, whatever the function's own parameters are.
// `network`: bytes from a socket, a websocket message, a queue payload, a remote response: whoever is on the other end wrote them
const REQUEST_PROVENANCE = new Set(['url-param', 'path-param', 'http-body', 'header', 'cookie', 'upload', 'network']);
// wai-extra's `requestSizeCheck (Just n) req` wraps the request so the body read after it fails past n bytes: a bound on every body read of the function.
const WAI_SIZE_CHECK = /(?:^|\.)requestSizeCheck$/;
// scotty's global body limit: `setMaxRequestBodySize kb` in the ScottyM block answers every body read of the application it builds with a 413.
const SCOTTY_BODY_LIMIT = /^Web\.Scotty(?:\.Trans)?\.setMaxRequestBodySize$/;

// Request text handed to a project helper: in `deleteEnum tableId list`, where the caller's `tableId` was read from the request, the helper's
// first parameter carries caller text for the partial-function, allocation and bounding rules (which do not follow calls themselves). Decided
// from the IR's RESOLVED call targets and the caller's own request reads, one hop per round, bounded rounds; a parameter the IR could not name
// (`$arg0`, a pattern) is skipped. Returns qid -> Set of parameter names.
function requestTextParams(ir) {
  const byQid = new Map();
  for (const fir of Object.values(ir.perFile)) for (const fn of fir.functions) byQid.set(fn.qid, fn);
  const out = new Map();
  const requestRead = (c) => { const s = sourceInfo(c.callee); return !!s && REQUEST_PROVENANCE.has(s.provenance); };
  const callsIn = (e) => { const r = []; for (const x of walk(e)) if (x.kind === 'call' && typeof x.callee === 'string') r.push(x); return r; };
  for (let round = 0; round < 4; round++) {
    let grew = false;
    for (const fn of byQid.values()) {
      // the function's own framework-supplied parameters (`hs:handler-param:*`) are request text from the start
      const from = new Set([...(out.get(fn.qid) || []), ...((fn.hs && fn.hs.paramSources) || []).filter((p) => /^hs:handler-param:/.test(p.decorator || '')).map((p) => p.name)]);
      for (let k = 0; k < 8; k++) {
        let g = false;
        for (const n of fnNodes(fn)) {
          if (n.kind !== 'assign' || !n.target || !n.source) continue;
          if (!from.has(n.target) && (callsIn(n.source).some(requestRead) || [...names(n.source)].some((x) => from.has(x)))) { from.add(n.target); g = true; }
        }
        if (!g) break;
      }
      const derived = (e) => [...names(e)].some((x) => from.has(x)) || callsIn(e).some(requestRead);
      const mark = (x) => {
        if (!x || !x.hs) return;
        // a call with every argument, or a partial application (`updateSchema (deleteEnum tableId)`: the IR keeps the supplied arguments as elements)
        const target = x.kind === 'call' && x.hs.status === 'resolved' ? x.hs.target : (x.kind === 'array' && x.hs.partial ? x.hs.partial.target : null);
        if (!target) return;
        const callee = byQid.get(target);
        if (!callee || callee === fn || !Array.isArray(callee.params)) return;
        ((x.kind === 'call' ? x.args : x.elements) || []).forEach((a, i) => {
          const p = callee.params[i];
          if (!p || typeof p !== 'string' || p.startsWith('$') || !derived(a)) return;
          if (!out.has(callee.qid)) out.set(callee.qid, new Set());
          if (!out.get(callee.qid).has(p)) { out.get(callee.qid).add(p); grew = true; }
        });
      };
      for (const n of fnNodes(fn)) for (const ex of [n.value, n.source, n.cond, ...(n.args || [])]) if (ex) for (const x of walk(ex)) mark(x);
      // a helper the IR inlined at its call site keeps its edge, with the arguments, on `fn.calls`
      for (const c of fn.calls || []) if (c && c.hs && c.hs.inlined) mark(c);
    }
    if (!grew) break;
  }
  return out;
}
// `replicateM n getLine` reads n lines: the count is an allocation (and an input loop) sized by whoever supplied n.
const ALLOCATORS = new Set(['replicate', 'Prelude.replicate', 'Data.List.replicate', 'Data.ByteString.replicate', 'Data.ByteString.Char8.replicate', 'Data.ByteString.Lazy.replicate', 'Data.Text.replicate', 'Data.Vector.replicate', 'Control.Monad.replicateM', 'Control.Monad.replicateM_', 'Data.Vector.replicateM', 'Data.List.genericReplicate']);
// zlib, bzlib and lzma: `decompress bytes` and `decompressWith params bytes` inflate whatever they are given; a compressed kilobyte can be gigabytes
const DECOMPRESSORS = /^Codec\.Compression\.(?:GZip|Zlib|BZip|Lzma)\.decompress(?:With)?$/;
const CLAMPS = /^(?:(?:Prelude|Data\.Ord)\.)?(?:min|clamp)$/;
const PARTIAL_NAMES = ['read', 'head', 'tail', 'last', 'init', 'maximum', 'minimum', 'foldr1', 'foldl1', 'maximumBy', 'minimumBy', 'toEnum', 'succ', 'pred', 'fromJust', 'cycle'];
const PARTIAL_MODULES = ['Prelude', 'Data.List', 'Data.Foldable', 'Data.Maybe'];
const PARTIALS = new Set([...PARTIAL_NAMES, ...PARTIAL_NAMES.flatMap((n) => PARTIAL_MODULES.map((m) => `${m}.${n}`)),
  ...['head', 'last', 'tail', 'init', 'maximum', 'minimum', 'index'].map((n) => `Data.Text.${n}`),
  // the Map/Set lookups and extremum selectors that raise on a missing key or an empty container
  ...['Data.Map', 'Data.Map.Strict', 'Data.HashMap.Strict', 'Data.IntMap', 'Data.IntMap.Strict'].map((m) => `${m}.!`),
  ...['Data.Map', 'Data.Map.Strict'].flatMap((m) => ['findMin', 'findMax', 'deleteFindMin', 'elemAt'].map((n) => `${m}.${n}`)), 'Data.Set.findMin', 'Data.Set.findMax', 'Data.Set.elemAt']);
// A call that tests whether a container is empty, a key is present or a value is available: the partial call beside it is conditional on that test.
const EMPTINESS_CHECK = /(?:^|\.)(?:null|notNull|isEmpty|length|size|isJust|isNothing|member|notMember|lookup|elem|notElem|nonEmpty|<match>)$/;
// A call whose result has a different shape from its argument (pieces of it, or a parse of it): a test of the argument says nothing about the result.
const SPLITTER = /(?:^|\.)(?:words|lines|splitOn|split|splitWhen|chunksOf|breakOn|decode|decodeStrict|eitherDecode|decodeEither|parseMaybe|parseEither|parse|readMaybe|readEither|reads)$/;
// Splitters whose result has at least one element for EVERY input, so `last`/`head` on the result is total: `Data.Text.split p ""` and `splitOn
// "." ""` are `[""]`, `Data.List.Split.splitOn`/`splitWhen`/`splitOneOf` give `[[]]`, `inits`/`tails`/`scanl`/`scanr`/`subsequences`/`permutations`
// are non-empty by definition. Module-qualified, because the ByteString `split` returns `[]` for an empty input and `words`/`lines`/`chunksOf` can
// be empty (PostgREST's `L.last $ T.split (== '.') key` was reported; `L.last (B.split '.' key)` still is).
const NONEMPTY_RESULT = /^(?:Data\.Text(?:\.Lazy)?\.(?:split|splitOn|inits|tails)|Data\.List\.Split\.(?:splitOn|splitWhen|splitOneOf)|Data\.List\.(?:inits|tails|scanl|scanl'|scanr|subsequences|permutations)|Data\.List\.NonEmpty\.toList|scanl|scanr)$/;
const SESSION_COOKIE = /(?:sess|sid|token|tok|auth|jwt|csrf|login|remember|secret)/i;
// The double-submit cookie of an XSRF defence: the page's script reads it, so HttpOnly is not an attribute it can have. Matched on the name
// expression (a literal, or the field/function/variable that carries the configured name), never on the value.
const XSRF_COOKIE = /xsrf|csrf/i;
const xsrfNamed = (e) => !!e && ((e.kind === 'literal' && XSRF_COOKIE.test(String(e.value))) || (e.kind === 'call' && XSRF_COOKIE.test(String(e.callee || ''))) || (e.kind === 'member' && XSRF_COOKIE.test(String(e.prop || ''))) || (e.kind === 'ident' && XSRF_COOKIE.test(String(e.name || ''))));

// What makes a bound variable security-shaped, and what makes a value sensitive for logging.
const SECURITY_VAR = /^(?:.*(?:token|secret|nonce|otp|csrf|apikey|api_?key|sessionid|session_?key|sessiontoken|resettoken)[a-z0-9_']*|key|iv|sessionId|sid)$/i;
const PASSWORD_VAR = /(?:^|[^a-z])(?:pass(?:word|wd|phrase)?|pwd|pw)(?:[^a-z]|$)|password/i;
const LOW_ENTROPY = /(?:pass(?:word|wd|phrase)?|pwd|ssn|creditcard|cardnumber|cvv|\bpin\b)/i;
// a variable whose name says it holds the HASH of a credential (`hashedPassword`, `passwordHash`, `tokenDigest`): the stored form, not the secret
const HASH_NAMED = /(?:hash|digest)/i;
// Every use of the identifier `n` inside `arg` is as the object of a member access whose field is not credential-shaped (`attemptUser attempt`).
function usedOnlyAsNonSensitiveField(arg, n) {
  let uses = 0; let fields = 0;
  const visit = (e, parent, d) => {
    if (!e || typeof e !== 'object' || d > 40) return;
    if (e.kind === 'ident' && e.name === n) {
      uses++;
      if (parent && parent.kind === 'member' && parent.object === e && typeof parent.prop === 'string' && !SENSITIVE.test(parent.prop)) fields++;
      return;
    }
    for (const k of Object.keys(e)) {
      if (k === 'hs') continue;
      const v = e[k];
      if (Array.isArray(v)) { for (const x of v) visit(x, e, d + 1); } else if (v && typeof v === 'object') visit(v, e, d + 1);
    }
  };
  visit(arg, null, 0);
  return uses > 0 && uses === fields;
}
// a value that is a one-time code only in context: `code` is a security value where the function talks about a reset, a verification, an OTP
const CONTEXT_CODE_VAR = /^(?:code|pin|passcode|otp)$/i;
const CODE_CONTEXT = /reset|verif|otp|one.?time|activation|confirm|2fa|mfa|two.?factor/i;
// A project function of this file whose every return value is a comparison, a conjunction or a boolean predicate (after `pure`/`return`).
function returnsYesNo(fir, callee) {
  const fn = (fir.functions || []).find((x) => x.name === callee || x.qid === callee || (x.qid || '').endsWith(`::${callee}`));
  if (!fn) return false;
  const rets = Object.values(fn.cfg.nodes).filter((n) => n.kind === 'return' && n.value);
  if (!rets.length) return false;
  return rets.every((n) => {
    let e = n.value;
    for (let i = 0; i < 6 && e && e.kind === 'call' && typeof e.callee === 'string' && /(?:^|\.)(?:pure|return|liftIO)$/.test(e.callee) && (e.args || []).length === 1; i++) e = e.args[0];
    if (!e) return false;
    if (e.kind === 'binary' && ['==', '/=', '!=', '&&', '||', '<', '>', '<=', '>='].includes(e.op)) return true;
    if (e.kind === 'logical') return true;
    if (e.kind === 'literal' && typeof e.value === 'boolean') return true;
    return e.kind === 'call' && typeof e.callee === 'string' && /(?:^|\.)(?:not|elem|notElem|null|isJust|isNothing|any|all|and|or)$/.test(e.callee);
  });
}

function fnMentions(fn, re) {
  for (const n of Object.values(fn.cfg.nodes)) {
    for (const k of ['source', 'value', 'cond']) {
      if (!n[k]) continue;
      for (const x of walk(n[k])) {
        if (x.kind === 'literal' && typeof x.value === 'string' && re.test(x.value)) return true;
        if (x.kind === 'call' && typeof x.callee === 'string' && re.test(x.callee)) return true;
      }
    }
    if (n.kind === 'call' && typeof n.callee === 'string' && re.test(n.callee)) return true;
    if (Array.isArray(n.args)) for (const a of n.args) for (const x of walk(a)) if (x.kind === 'literal' && typeof x.value === 'string' && re.test(x.value)) return true;
  }
  return false;
}
export const SENSITIVE = /(?:pass(?:word|wd|phrase)?|pwd|(?:^|[^a-z])pw(?:[^a-z]|$)|secret|token|api_?key|ssn|credit_?card|card_?number|cvv|authorization|bearer|private_?key|session_?id)/i;
// Producers whose result is a filesystem path: a credential-shaped NAME bound from one (`pwd <- getCurrentDirectory`, the Unix "print
// working directory" idiom) holds a path, not a password, so the sensitive-logging rule judges the producer, not the name. Module-qualified:
// the IR qualifies a resolved library call, and an unqualified name of the same spelling is not one of these.
const PATH_PRODUCERS = new Set([
  'getCurrentDirectory', 'getHomeDirectory', 'getTemporaryDirectory', 'getUserDocumentsDirectory', 'getAppUserDataDirectory', 'getXdgDirectory',
  'getXdgDirectoryList', 'canonicalizePath', 'makeAbsolute', 'makeRelativeToCurrentDirectory', 'findExecutable', 'findExecutables', 'findFile',
  'listDirectory', 'getDirectoryContents',
].map((n) => `System.Directory.${n}`).concat(['System.Environment.getExecutablePath', 'System.Posix.Directory.getWorkingDirectory']));
// (a helper that keeps only a few characters of the value, `lastFour`, `last4`, `fingerprint`, `takeEnd`, is a masking helper by its name too)
const REDACTOR = /(?:^|\.)(?:redact|mask|scrub|obfuscate|anonymi[sz]e|censor|length|null|takeEnd|fingerprint|abbreviate|truncate)$|(?:^|\.)(?:redact|mask|scrub|obfuscate|anonymi[sz]e|censor|last(?:four|4|digits|chars)|fingerprint)/i;

const kids = (e) => {
  const out = [];
  for (const k of ['left', 'right', 'object', 'value', 'callee']) if (e[k] && typeof e[k] === 'object') out.push(e[k]);
  for (const k of ['args', 'elements', 'branches', 'parts']) if (Array.isArray(e[k])) out.push(...e[k]);
  if (Array.isArray(e.props)) for (const p of e.props) if (p && p.value) out.push(p.value);
  if (e.hs && e.hs.selector && typeof e.hs.selector === 'object') out.push(e.hs.selector);   // `lookup key t`: the key decides the outcome
  if (e.hs && e.hs.inner && typeof e.hs.inner === 'object') out.push(e.hs.inner);              // `read s :: Int`: a number to the taint engine, still an expression here
  return out;
};

// Marks every node under an inlined helper's root with the helper's qid (`hs.inlineCtx`); idempotent, so a cached IR is marked once.
function markInlined(e, ctx, depth) {
  if (!e || typeof e !== 'object' || depth > 60) return;
  const here = (e.hs && e.hs.inlinedFrom) || ctx;
  if (here && !(e.hs && e.hs.inlineCtx)) e.hs = { ...(e.hs || {}), inlineCtx: here };
  for (const k of Object.keys(e)) {
    if (k === 'hs') continue;
    const v = e[k];
    if (Array.isArray(v)) { for (const x of v) markInlined(x, here, depth + 1); }
    else if (v && typeof v === 'object') markInlined(v, here, depth + 1);
  }
}

function* walk(e, depth = 0) {
  if (!e || typeof e !== 'object' || depth > 80) return;
  yield e;
  for (const c of kids(e)) yield* walk(c, depth + 1);
}

// Does a recursive call of `fn` take an argument built from the result of the read call `read`? The read's result is the variable its statement
// assigns; a value is built from it through the function's assignments (closure). Answered from the IR, never from a name.
// Is the clock reading `read` (a call in `node`) used only as an operand of time arithmetic or a time comparison? The value is the one the
// statement binds (`now <- getPOSIXTime`), or the call itself when it sits inside an expression; every use must have an arithmetic or comparison
// ancestor with another operand (`round now + ttl`, `diffUTCTime exp now`, `now > exp`), numeric conversions being transparent. A use that reaches
// anything else (`show now`, a return of the bare value, a hash) keeps the finding. Decided from the IR, never from a name.
const TIME_ARITH_CALL = /(?:^|\.)(?:diffUTCTime|addUTCTime|diffDays|addDays|compare|max|min)$/;
const NUMERIC_WRAP = /(?:^|\.)(?:round|truncate|floor|ceiling|realToFrac|fromIntegral|toRational|fromRational|utcTimeToPOSIXSeconds|posixSecondsToUTCTime|nominalDiffTimeToSeconds)$/;
// The walkers the two clock judgements share. `isArith`: time arithmetic, a comparison, or a signing call (a clock inside a SIGNED structure is a
// claim, not the secret: the signature carries the security). `usesOk(root, isUse)`: every path from `root` to a use passes through one of those,
// or the use is an argument a project helper treats as time (`helperOk`, followed three hops at most through the helper's parameter).
const SIGN_CALL = /(?:^|\.)(?:sign|signJWT|signJwt|encodeSigned|hmac\w*|hmacSign|signWith|createJWT|mkSignature)$/i;
function clockWalkers(resolve, depth) {
  const isArith = (x) => (x.kind === 'binary' && ['+', '-', '<', '>', '<=', '>=', '*'].includes(x.op)) || (x.kind === 'call' && typeof x.callee === 'string' && ((TIME_ARITH_CALL.test(x.callee) && (x.args || []).length >= 2) || SIGN_CALL.test(x.callee)));
  const helperOk = (call, argIdx) => {
    if (!resolve || depth > 2 || !call.hs || call.hs.status !== 'resolved' || !call.hs.target) return false;
    const callee = resolve(call.hs.target);
    if (!callee || !Array.isArray(callee.params) || !callee.params[argIdx]) return false;
    return paramOnlyInTimeArithmetic(callee, callee.params[argIdx], resolve, depth + 1);
  };
  const usesOk = (root, isUse) => {
    let all = true; let any = false;
    const visit = (x, arith, d) => {
      if (!all || !x || typeof x !== 'object' || d > 60) return;
      if (isUse(x)) { any = true; if (!arith) all = false; return; }
      const here = arith || isArith(x);
      if (!here && x.kind === 'call' && Array.isArray(x.args)) {
        let covered = false;
        x.args.forEach((a, i) => { if (a && isUse(a) && helperOk(x, i)) { covered = true; any = true; } });
        if (covered) { for (const a of x.args) if (!(a && isUse(a))) visit(a, here, d + 1); return; }
      }
      for (const k of Object.keys(x)) { if (k === 'hs') continue; const v = x[k]; if (Array.isArray(v)) { for (const y of v) visit(y, here, d + 1); } else if (v && typeof v === 'object') visit(v, here, d + 1); }
    };
    visit(root, false, 0);
    return { all, any };
  };
  return { isArith, usesOk };
}

// A helper's PARAMETER (`signedApiToken api now`): the parameter, and every value built from it by numeric wrappers alone (`floor (utcTimeToPOSIXSeconds
// now)`, with or without a type annotation the IR keeps in `hs.inner`), is used only in time arithmetic, comparisons or under a signing call.
function paramOnlyInTimeArithmetic(fn, pname, resolve, depth) {
  const nodes = Object.values((fn.cfg && fn.cfg.nodes) || {});
  const tracked = new Set([pname]);
  const unwrap = (e) => { let x = e; for (let i = 0; i < 6 && x; i++) { if (x.kind === 'literal' && x.hs && x.hs.inner) x = x.hs.inner; else if (x.kind === 'call' && typeof x.callee === 'string' && NUMERIC_WRAP.test(x.callee) && (x.args || []).length === 1) x = x.args[0]; else break; } return x; };
  for (let round = 0; round < 6; round++) {
    let grew = false;
    for (const n of nodes) if (n.kind === 'assign' && n.target && n.source && !tracked.has(n.target)) { const u = unwrap(n.source); if (u && u.kind === 'ident' && tracked.has(u.name)) { tracked.add(n.target); grew = true; } }
    if (!grew) break;
  }
  const { usesOk } = clockWalkers(resolve, depth);
  const isUse = (x) => x.kind === 'ident' && tracked.has(x.name);
  let seen = false;
  for (const n of nodes) {
    for (const root of [n.value, n.source, n.cond, ...(n.args || [])]) {
      if (!root) continue;
      // the wrapper assignments that only rename the value are the tracking itself, not a use
      if (n.kind === 'assign' && root === n.source && tracked.has(n.target) && unwrap(root) && unwrap(root).kind === 'ident' && tracked.has(unwrap(root).name)) continue;
      const r = usesOk(root, isUse);
      if (r.any) seen = true;
      if (!r.all) return false;
    }
  }
  return seen || true;   // a parameter never used is not a security value either
}

function clockOnlyInTimeArithmetic(fn, node, read, resolve = null, depth = 0) {
  const nodes = Object.values((fn.cfg && fn.cfg.nodes) || {});
  const { usesOk } = clockWalkers(resolve, depth);
  if (node.kind === 'assign' && node.target && node.source) {
    const bare = node.source === read || (node.source.kind === 'call' && node.source.args && node.source.args.length === 1 && node.source.args[0] === read && NUMERIC_WRAP.test(String(node.source.callee)));
    if (!bare) return usesOk(node.source, (x) => x === read).all;   // the clock inside an expression of its own statement
    const v = node.target; let seen = false;
    for (const n of nodes) {
      if (n === node) continue;
      for (const root of [n.value, n.source, n.cond, ...(n.args || [])]) {
        if (!root) continue;
        const r = usesOk(root, (x) => x.kind === 'ident' && x.name === v);
        if (r.any) seen = true;
        if (!r.all) return false;
      }
    }
    return seen;
  }
  for (const root of [node.value, node.source, node.cond, ...(node.args || [])]) if (root) { const r = usesOk(root, (x) => x === read); if (r.any) return r.all; }
  return false;
}

function loopCarriesRead(fn, read) {
  const nodes = Object.values((fn.cfg && fn.cfg.nodes) || {});
  const seeds = new Set();
  for (const n of nodes) if (n.kind === 'assign' && n.target && n.source && [...walk(n.source)].some((x) => x === read)) seeds.add(n.target);
  if (!seeds.size) return true;   // a read whose result is not bound (`recv conn n >> loop`) is not judged: keep the finding
  const derived = new Set(seeds);
  for (let grew = true; grew;) {
    grew = false;
    for (const n of nodes) if (n.kind === 'assign' && n.target && n.source && !derived.has(n.target) && [...names(n.source)].some((v) => derived.has(v))) { derived.add(n.target); grew = true; }
  }
  for (const n of nodes) for (const root of [n.value, n.source, n.cond, ...(n.args || [])]) {
    if (!root) continue;
    for (const x of walk(root)) if (x.kind === 'call' && x.hs && x.hs.target === fn.qid && (x.args || []).some((a) => [...names(a)].some((v) => derived.has(v)))) return true;
  }
  return false;
}

function names(e, out = new Set()) {
  for (const x of walk(e)) {
    if (x.kind === 'ident' && x.name && !(x.hs && x.hs.functionRef)) out.add(x.name);
    if (x.kind === 'member' && x.prop) out.add(`.${x.prop}`);
  }
  return out;
}

const isLiteralLike = (e, depth = 0) => {
  if (!e || depth > 8) return false;
  if (e.kind === 'literal') return true;
  if (e.kind === 'array') return e.elements.length > 0 && e.elements.every((x) => isLiteralLike(x, depth + 1));
  // B.pack "lit", fromString "lit", replicate n lit, T.encodeUtf8 "lit": a conversion of constants is a constant
  if (e.kind === 'call' && /(?:^|\.)(?:pack|fromString|replicate|encodeUtf8|fromStrict|toStrict|singleton)$/.test(e.callee || '')) return (e.args || []).length > 0 && e.args.every((x) => isLiteralLike(x, depth + 1));
  return false;
};

// A concatenation of literals only (`"a=" <> "0" <> "; Path=/"`).
const constantConcat = (e, depth = 0) => {
  if (!e || depth > 12) return false;
  if (e.kind === 'literal') return true;
  if (e.kind === 'binary' && e.hs && e.hs.concat) return constantConcat(e.left, depth + 1) && constantConcat(e.right, depth + 1);
  if (e.kind === 'call' && /(?:^|\.)(?:pack|fromString|encodeUtf8|fromStrict|toStrict)$/.test(e.callee || '') && e.args && e.args.length === 1) return constantConcat(e.args[0], depth + 1);
  return false;
};

function fnNodes(fn) { return Object.values(fn.cfg.nodes); }

// The text a concatenation spells out, in order, skipping the parts that are not literals (`"session_id=" <> sid <> "; Path=/"` -> `session_id=; Path=/`).
function literalTextOf(e, depth = 0) {
  if (!e || depth > 12) return '';
  if (e.kind === 'literal' && typeof e.value === 'string') return e.value;
  if (e.kind === 'binary' && e.hs && e.hs.concat) return literalTextOf(e.left, depth + 1) + literalTextOf(e.right, depth + 1);
  if (e.kind === 'call' && /(?:^|\.)(?:pack|fromString|encodeUtf8|fromStrict|toStrict)$/.test(e.callee || '') && e.args && e.args.length === 1) return literalTextOf(e.args[0], depth + 1);
  return '';
}

function snippetOf(text, line) {
  if (!text || !Number.isInteger(line) || line < 1) return '';
  const l = text.split('\n')[line - 1];
  return typeof l === 'string' ? codeOfLine(l).slice(0, 240) : '';
}

// An unbounded read is a resource-exhaustion finding when the party that fills the input is not the operator. A handle opened on a
// local file, a child process's pipe or a handle passed in is the operator's own (a file's size is what the file system says); a
// socket or connection handle is filled by the peer. A read of standard input is the operator's in a program's own control flow, and
// the caller's only in an entry point nothing in the analysed code calls (a library function handing back whatever its caller pipes in).
const NETWORK_HANDLE_CALL = /(?:^|\.)(?:socketToHandle|connectTo|accept|acceptOn|openTCPConnection)$/;

/**
 * Are this function's callers outside the analysed code? With no project-reachability verdict, or an `unknown` one, the answer is exactly what it
 * has always been (nothing in the analysed code calls or references it). A function no caller can reach (`unreachable-in-project`) has none. One
 * reached from an entry point takes its parameters from that path, EXCEPT a root nothing in the analysed code calls (a framework handler, a foreign
 * export, code the parser withheld): its caller is outside.
 *
 * A function of an exposed module (`external-api`) is DELIBERATELY answered as today: the plan for this change said "a public API's callers are
 * external, so true", but for an exposed function that something in the project also calls that turns on the partial-function and unbounded-read
 * rules for every such function, and on the development set it added seven flagged sites and no true positive (precision 35.7% -> 23.8%). The
 * status is still recorded and still keeps the taint finding at full severity; it just does not widen these two rules. Flipping it is the one line
 * below, with that measurement as the cost.
 */
export function callersUnknown(fn) {
  const hs = (fn && fn.hs) || {};
  const r = hs.reachability || null;
  if (!r || r.status === 'unknown' || r.status === 'external-api') return !hs.reached;
  if (r.status === 'entrypoint-reachable') return !hs.reached && r.rootKind !== 'main';
  return false;
}
function readsOutsideInput(fn, callee, args, importsNetwork) {
  const h = args && args[0];
  const isStdin = !!h && h.kind === 'ident' && /(?:^|\.)stdin$/.test(h.name || '');
  const handleRead = /hGetContents$/.test(callee) && !isStdin;
  // the networking packages are not all in the model registry, so a call keeps its bare name; the module imports say which library it is
  if (handleRead) return !!importsNetwork && (fn.calls || []).some((x) => typeof x.callee === 'string' && NETWORK_HANDLE_CALL.test(x.callee));
  const hs = fn.hs || {};
  return callersUnknown(fn) && !/(?:^|\.)main$/.test(fn.name || '');
}

const EQUALITY_OPS = new Set(['==', '/=', '!=']);
// `encodeSigned` is a JWT signature; a bare `encode` (Data.ByteString.Base64, Base16, Data.Text.Encoding) is formatting and is in FORMAT below: it read
// wai-app-static's `encode (MD5.hash bs)`, an ETag, as a signing use.
const VERIFY_CALL = /(?:^|\.)(?:constEq|secureCompare|verify\w*|authenticate\w*|checkPassword|validate\w*|hmac\w*|sign\w*|jwt\w*|encodeSigned)$/i;
// Whole camelCase / snake_case words: `sig` must not match `design`, `mac` must not match `machine`.
const CREDENTIAL_WORDS = new Set(['token', 'secret', 'nonce', 'otp', 'csrf', 'apikey', 'session', 'signature', 'sig', 'mac', 'hmac', 'credential', 'credentials', 'auth', 'cookie', 'passcode', 'cert', 'fingerprint']);
const CREDENTIAL_NAME = { test: (name) => String(name).replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().split(/[^a-z0-9]+/).some((w) => CREDENTIAL_WORDS.has(w)) };

/**
 * Why a weak-hash call is a security matter: the list is empty when the digest is only an identifier or its use is not visible.
 * Everything is read from the function's own IR (a value compared, bound to a credential-shaped name, hashing a secret-shaped value,
 * handed to a signing or verifying call); nothing is read from comments or from the file's name.
 */
function weakDigestUse(fn, node, hashCall, hashArgs, fnBase) {
  const reasons = [];
  const nodes = Object.values(fn.cfg.nodes);
  const exprsOf = (n) => [n.source, n.value, n.cond, ...(n.args || [])].filter(Boolean);
  const hasNode = (x, target) => { for (const y of walk(x)) if (y === target) return true; return false; };
  // 1. what is hashed
  const hashed = (hashArgs || []).flatMap((a) => [...names(a)]).map((n) => n.replace(/^\./, ''));
  if (hashed.some((n) => SENSITIVE.test(n) && !PASSWORD_VAR.test(n))) reasons.push('hashes a secret-shaped value');
  // 2. values carrying the digest: the assignment target and everything derived from it
  const carriers = new Set();
  // the digest travels through formatting (`show`, `pack`, hex encoding, concatenation), not through an arbitrary call that merely receives it
  const FORMAT = /(?:^|\.)(?:show|pack|unpack|take|drop|toLower|toUpper|showDigest|convertToBase|encode\w*|decode\w*|fromStrict|toStrict|toString|fromString|digestToHexByteString|toHex|hexlify|concat|append|map|fmap|fromText|toText)$/;
  const flowsFrom = (e, depth = 0) => {
    if (!e || depth > 10) return false;
    if (e === hashCall) return true;
    if (e.kind === 'ident') return carriers.has(e.name);
    if (e.kind === 'binary' && e.hs && e.hs.concat) return flowsFrom(e.left, depth + 1) || flowsFrom(e.right, depth + 1);
    if (e.kind === 'call' && typeof e.callee === 'string' && FORMAT.test(e.callee)) return (e.args || []).some((a) => flowsFrom(a, depth + 1));
    if (e.kind === 'call' && e === hashCall) return true;
    return false;
  };
  if (node.kind === 'assign' && node.target && node.source && flowsFrom(node.source)) carriers.add(node.target);
  for (let round = 0; round < 8; round++) {
    let grew = false;
    for (const n of nodes) if (n.kind === 'assign' && n.target && n.source && !carriers.has(n.target) && flowsFrom(n.source)) { carriers.add(n.target); grew = true; }
    if (!grew) break;
  }
  const carries = (x) => !!x && (flowsFrom(x) || [...names(x)].some((y) => carriers.has(y)));
  let compared = false; let signed = false;
  for (const n of nodes) {
    for (const root of exprsOf(n)) {
      for (const x of walk(root)) {
        if (x.kind === 'binary' && EQUALITY_OPS.has(x.op) && (carries(x.left) || carries(x.right))) compared = true;
        if (x.kind === 'call' && typeof x.callee === 'string' && VERIFY_CALL.test(x.callee) && (x.args || []).some((a) => carries(a))) signed = true;
      }
    }
  }
  if (compared) reasons.push('the digest is compared with another value');
  if (signed) reasons.push('the digest is passed to a verifying or signing call');
  // 3. what it becomes: a credential-shaped binding, or the result of a credential-shaped function
  const bound = [...carriers].find((c) => CREDENTIAL_NAME.test(c) || SECURITY_VAR.test(c));
  if (bound) reasons.push(`the digest is bound to \`${bound}\``);
  const returned = nodes.some((n) => n.kind === 'return' && n.value && carries(n.value));
  if (returned && (SECURITY_FN.test(fnBase) || CREDENTIAL_NAME.test(fnBase))) reasons.push(`the digest is the result of \`${fnBase}\``);
  return reasons;
}

/**
 * The migration shape: a fast password hash kept ONLY to verify hashes stored before a password KDF was introduced. True when every
 * use of the function, in every file, is an operand of an equality (nothing new is stored with it) and a function that compares with
 * it also computes a password KDF, directly or through one project function (`verify stored salt pw = if legacy stored then stored ==
 * oldHash salt pw else stored == kdfHash salt pw`). The weak hash is still computed, so the finding is kept at `info` with this reason;
 * a function that is also used to STORE a hash, or whose comparisons sit beside no KDF, is the full finding. Decided from the IR only,
 * never from a name (`hashPasswordLegacy` is not evidence; the comparison and the KDF are).
 */
function legacyVerifierOnly(fn, ir, memo) {
  if (memo.has(fn.qid)) return memo.get(fn.qid);
  const allFns = Object.values(ir.perFile).flatMap((x) => x.functions || []);
  const byQid = new Map(allFns.map((x) => [x.qid, x]));
  const usesF = (e) => !!e.hs && ((e.kind === 'call' && e.hs.target === fn.qid) || e.hs.inlinedFrom === fn.qid);
  // A project function that IS the PBKDF2 construction written out (RFC 8018 section 5.2) counts as a KDF call: an HMAC of a modelled module,
  // repeated with `iterate`, folded with `xor`, in the function or its local (where-bound) definitions. Decided from the calls the IR recorded,
  // never from a name; a function that only calls an HMAC once, or iterates without the xor fold, is not a derivation and keeps the full finding.
  const writtenOutKdf = (g) => {
    const own = allFns.filter((h) => h.file === g.file && (h.qid === g.qid || (typeof h.name === 'string' && h.name.startsWith(`${g.name}.`))));
    const calls = own.flatMap((h) => (h.calls || []).map((c) => c.callee));
    return calls.some((c) => HMAC_CALLS.has(c)) && calls.some((c) => ITERATE_CALLS.has(c)) && calls.some((c) => c === 'Data.Bits.xor');
  };
  const kdfCall = (c) => typeof c === 'string' && (STRONG_KDF.test(c) || PBKDF2_CALLS.has(c));
  const hasKdf = (g, depth) => writtenOutKdf(g) || (g.calls || []).some((c) => kdfCall(c.callee) || (c.hs && c.hs.target && c.hs.target !== g.qid && byQid.has(c.hs.target) && (writtenOutKdf(byQid.get(c.hs.target)) || (depth < 1 && hasKdf(byQid.get(c.hs.target), depth + 1)))));
  let uses = 0; let compared = 0; let besideKdf = false;
  const visit = (e, parent, g, depth) => {
    if (!e || typeof e !== 'object' || depth > 60) return;
    if (usesF(e)) {
      uses++;
      if (parent && parent.kind === 'binary' && EQUALITY_OPS.has(parent.op)) { compared++; if (hasKdf(g, 0)) besideKdf = true; }
      return;     // under an inlined root the nodes are the helper's own body, not further uses of it
    }
    for (const k of Object.keys(e)) {
      if (k === 'hs') continue;
      const v = e[k];
      if (Array.isArray(v)) { for (const x of v) visit(x, e, g, depth + 1); } else if (v && typeof v === 'object') visit(v, e, g, depth + 1);
    }
  };
  for (const g of allFns) {
    if (g.qid === fn.qid) continue;
    for (const n of Object.values(g.cfg.nodes)) for (const root of [n.source, n.value, n.cond, ...(n.args || [])]) visit(root, null, g, 0);
  }
  const r = uses > 0 && compared === uses && besideKdf;
  memo.set(fn.qid, r);
  return r;
}

/**
 * @param {Record<string,string>} files path -> source (only Haskell files are read)
 * @param {object} [opts]
 * @param {Record<string,string>} [opts.packageVersions] package name -> resolved version, when known
 * @returns {{findings: object[], controls: object[], notes: object[]}}
 */
// ── syntax-shape rules (round 24) ─────────────────────────────────────────────
// Two rules read the expression tree of haskell-syntax.js instead of the lowered IR, because what they describe is the SHAPE of one
// expression (which operand a literal is compared with, where a widening sits relative to a multiplication), and the IR lowers sections,
// comprehension guards and operator applications to forms that no longer say so. A file is parsed here only when a cheap text test says
// the shape can be present, so the second parse is paid by few files.
const SPLIT_PATH_MODULE = /(?:^|\.)(?:FilePath|OsPath)(?:\.|$)/;
// A per-element use of the pieces: the first argument is the predicate (or the mapped function), the second the list.
const ELEMENT_COMBINATORS = new Set(['filter', 'any', 'all', 'takeWhile', 'dropWhile', 'map', 'fmap', 'find', 'partition', 'span', 'break', 'dropWhileEnd', 'takeWhileEnd', 'mapMaybe', 'concatMap']);
const MEMBERSHIP = new Set(['elem', 'notElem']);
const EQUALITY = new Set(['==', '/=']);
const APPLY_CHAIN = new Set(['.', '$', '$!', '&', '<$>', '<&>', '>>>', '<<<']);
// Anything that removes the trailing separator (or tests for it) means the comparison is not on raw splitPath pieces.
const SEPARATOR_AWARE = new Set(['dropTrailingPathSeparator', 'splitDirectories', 'equalFilePath', 'dropWhileEnd', 'stripSuffix', 'isPathSeparator', 'hasTrailingPathSeparator', 'takeWhileEnd']);
const NARROW_INT = new Set(['Int8', 'Int16', 'Int32', 'Word8', 'Word16', 'Word32']);
const MUTABLE_VECTOR_MODULE = /(?:^|\.)Mutable(?:\.|$)|MVector/;
const VECTOR_OR_BYTES_MODULE = /^Data\.(?:Vector|ByteString|Primitive)(?:\.|$)/;
const BYTES_MODULE = /^Data\.ByteString(?:\.|$)/;
// name -> the module its qualifier (or its unqualified import) must resolve to; null: the name alone identifies the allocator.
const SIZED_ALLOCATORS = new Map([
  ['new', MUTABLE_VECTOR_MODULE], ['unsafeNew', MUTABLE_VECTOR_MODULE],
  ['replicate', VECTOR_OR_BYTES_MODULE], ['replicateM', VECTOR_OR_BYTES_MODULE],
  ['create', BYTES_MODULE], ['unsafeCreate', BYTES_MODULE],
  ['mallocBytes', null], ['callocBytes', null], ['mallocForeignPtrBytes', null], ['mallocPlainForeignPtrBytes', null], ['allocaBytes', null],
  ['newArray', null], ['newArray_', null], ['newByteArray', null], ['newPinnedByteArray', null],
]);
const SHAPE_A_HINT = /\bsplitPath\b/;
const SHAPE_B_HINT = /\b(?:Int|Word)(?:8|16|32)\b/;
const allocatorHint = (text) => [...SIZED_ALLOCATORS.keys()].some((name) => text.includes(name));

const unparen = (e) => { while (e && (e.t === 'paren' || e.t === 'typed') && e.e) e = e.e; return e; };
const isAstNode = (x) => !!x && typeof x === 'object' && typeof x.t === 'string';
function astKids(e) {
  const out = [];
  for (const k of Object.keys(e)) {
    const v = e[k];
    if (!v || typeof v !== 'object') continue;
    if (Array.isArray(v)) { for (const x of v) if (x && typeof x === 'object') out.push(x); } else out.push(v);
  }
  return out;
}
// Every object under a node (expressions, patterns, statements, clauses and the plain holders between them), pre-order, bounded.
function astAll(root, skip = null) {
  const out = [];
  const stack = [root];
  while (stack.length && out.length < 200000) {
    const e = stack.pop();
    if (!e || typeof e !== 'object' || e === skip) continue;
    out.push(e);
    const ks = astKids(e);
    for (let i = ks.length - 1; i >= 0; i--) stack.push(ks[i]);
  }
  return out;
}
const isStr = (e, v) => { const x = unparen(e); return !!x && x.t === 'lit' && x.kind === 'str' && x.v === v; };
const listHolds = (e, v) => { const x = unparen(e); return !!x && x.t === 'list' && (x.items || []).some((i) => isStr(i, v)); };
const isVarNamed = (e, name) => { const x = unparen(e); return !!x && x.t === 'var' && !x.qual && x.name === name; };

function shapeModuleFacts(parse) {
  const imports = parse.imports || [];
  const qualified = new Map();
  for (const im of imports) { const k = im.as || im.module; qualified.set(k, [...(qualified.get(k) || []), im.module]); }
  const topNames = new Set();
  for (const d of parse.decls || []) if (d.t === 'clause') topNames.add(d.name);
  // the modules a name can come from: its qualifier's, or every unqualified import that brings the name into scope
  const modulesOf = (v) => {
    if (v.qual) return qualified.get(v.qual) || [];
    if (topNames.has(v.name)) return [];
    return imports.filter((im) => !im.qualified && (im.items == null || (im.hiding ? !im.items.includes(v.name) : im.items.includes(v.name)))).map((im) => im.module);
  };
  const units = [];
  for (const d of parse.decls || []) if (d.t === 'clause' || d.t === 'patbind') units.push(d);
  for (const holder of [...(parse.instances || []), ...(parse.classes || [])]) for (const d of holder.decls || []) if (d.t === 'clause' || d.t === 'patbind') units.push(d);
  return { modulesOf, topNames, units };
}

// Rule: an equality or membership test against ".." on the pieces splitPath returns. Every piece but the last keeps its separator
// ("a/../b" splits to "a/", "../", "b"), so the test never matches a ".." in the middle of a path and the filter built on it lets it through.
function dotDotOverSplitPath(parse, facts) {
  const hits = [];
  const isSplitPath = (e) => e.t === 'var' && e.name === 'splitPath' && facts.modulesOf(e).some((m) => SPLIT_PATH_MODULE.test(m));
  // a predicate defined by name: a local binding of the unit first, then a top-level one
  const clauseNamed = (unitNodes, name) => unitNodes.find((n) => n.t === 'clause' && n.name === name && n.clause && n.clause.pats.length === 1)
    || (parse.decls || []).find((n) => n.t === 'clause' && n.name === name && n.clause && n.clause.pats.length === 1) || null;
  // the line of a ".." test on the variable `x` itself (not on something computed from it) inside `body`
  const testOn = (body, x) => {
    for (const n of astAll(body)) {
      if (n.t === 'op' && EQUALITY.has(n.op) && ((isVarNamed(n.l, x) && isStr(n.r, '..')) || (isVarNamed(n.r, x) && isStr(n.l, '..')))) return n.line;
      if (n.t === 'op' && MEMBERSHIP.has(n.op) && isVarNamed(n.l, x) && listHolds(n.r, '..')) return n.line;
      if (n.t === 'app' && n.f && n.f.t === 'var' && MEMBERSHIP.has(n.f.name) && n.args.length === 2 && isVarNamed(n.args[0], x) && listHolds(n.args[1], '..')) return n.line;
    }
    return null;
  };
  const predicateLine = (p0, unitNodes) => {
    let p = unparen(p0);
    // `not . (== "..")`: the piece reaches the rightmost function of the composition
    while (p && p.t === 'op' && p.op === '.') p = unparen(p.r);
    if (!p) return null;
    if ((p.t === 'rsec' || p.t === 'lsec') && EQUALITY.has(p.op) && isStr(p.e, '..')) return p.line;
    if (p.t === 'rsec' && MEMBERSHIP.has(p.op) && listHolds(p.e, '..')) return p.line;
    if (p.t === 'lam' && (p.params || []).length === 1 && p.params[0].t === 'pvar') return testOn(p.body, p.params[0].name);
    if (p.t === 'var' && !p.qual) { const c = clauseNamed(unitNodes, p.name); if (c && c.clause.pats[0].t === 'pvar') return testOn(c.clause.rhs, c.clause.pats[0].name); }
    return null;
  };
  for (const unit of facts.units) {
    const nodes = astAll(unit);
    if (!nodes.some((n) => isSplitPath(n))) continue;
    // the code also handles the separator somewhere in this binding: not judged
    if (nodes.some((n) => (n.t === 'var' && SEPARATOR_AWARE.has(n.name)) || (n.t === 'lit' && n.kind === 'str' && /^\.\.[\\/]$/.test(String(n.v))))) continue;
    // names of the binding that hold the pieces (`parts = splitPath p`, and names built from those)
    const pieceNames = new Set();
    const bindings = [];
    for (const n of nodes) {
      if (n.t === 'clause' && n !== unit && n.clause && n.clause.pats.length === 0) bindings.push([n.name, n.clause.rhs]);
      else if ((n.t === 'sbind' || n.t === 'patbind') && n.pat && n.pat.t === 'pvar') bindings.push([n.pat.name, n.e || n.rhs]);
    }
    const holdsPieces = (e, skip = null) => !!e && astAll(e, skip).some((n) => isSplitPath(n) || (n.t === 'var' && !n.qual && pieceNames.has(n.name)));
    for (let round = 0; round < 6; round++) { let grew = false; for (const [nm, rhs] of bindings) if (!pieceNames.has(nm) && holdsPieces(rhs)) { pieceNames.add(nm); grew = true; } if (!grew) break; }
    const parentOf = new Map();
    for (const n of nodes) for (const k of astKids(n)) if (!parentOf.has(k)) parentOf.set(k, n);
    // what a partially applied combinator is applied to: the chain of `.`, `$` and friends it sits in
    const chainAround = (n) => { let top = null; let cur = n; for (;;) { const up = parentOf.get(cur); if (!up) break; if (up.t === 'paren' || (up.t === 'op' && APPLY_CHAIN.has(up.op))) { top = up; cur = up; } else break; } return top; };
    for (const n of nodes) {
      let line = null;
      if (n.t === 'app' && n.f && n.f.t === 'var' && ELEMENT_COMBINATORS.has(n.f.name) && n.args.length >= 1) {
        const over = n.args.length >= 2 ? n.args[1] : chainAround(n);
        if (over && holdsPieces(over, n.args[0])) line = predicateLine(n.args[0], nodes);
      } else if (n.t === 'app' && n.f && n.f.t === 'var' && MEMBERSHIP.has(n.f.name) && n.args.length >= 1 && isStr(n.args[0], '..')) {
        const over = n.args.length >= 2 ? n.args[1] : chainAround(n);
        if (over && holdsPieces(over)) line = n.line;
      } else if (n.t === 'op' && MEMBERSHIP.has(n.op) && isStr(n.l, '..') && holdsPieces(n.r)) {
        line = n.line;
      } else if (n.t === 'listcomp') {
        for (const q of n.quals || []) {
          if (q.t !== 'qbind' || !q.pat || q.pat.t !== 'pvar' || !holdsPieces(q.e)) continue;
          line = testOn({ t: 'holder', quals: (n.quals || []).filter((x) => x !== q), head: n.head }, q.pat.name);
          if (line != null) break;
        }
      }
      if (Number.isFinite(line)) hits.push({ line });
    }
  }
  return hits;
}

// Rule: `fromIntegral (w * h)` as an allocation size, where `w` or `h` has a 32-bit or narrower type. `*` keeps its operands' type, so the
// product wraps in that type and the widening comes too late: the buffer is smaller than the code that fills it assumes.
function narrowProductAllocations(parse, facts) {
  const hits = [];
  const T = parse.tokens || [];
  const isSp = (t, v) => !!t && t.t === 'sp' && t.v === v;
  // record fields declared with a narrow type: `{ width :: !Int32, .. }`. A name declared with another type elsewhere is not narrow.
  const fieldTypes = new Map();
  for (let i = 1; i < T.length; i++) {
    if (!(T[i].t === 'rop' && T[i].v === '::') || T[i - 1].t !== 'var') continue;
    const fieldNames = [T[i - 1].v];
    let j = i - 2;
    while (isSp(T[j], ',') && T[j - 1] && T[j - 1].t === 'var' && (isSp(T[j - 2], ',') || isSp(T[j - 2], '{'))) { fieldNames.push(T[j - 1].v); j -= 2; }
    if (!isSp(T[j], '{') && !isSp(T[j], ',')) continue;
    let k = i + 1;
    while (T[k] && T[k].t === 'op' && (T[k].v === '!' || T[k].v === '~')) k++;
    const ty = T[k] && T[k].t === 'con' && (isSp(T[k + 1], ',') || isSp(T[k + 1], '}')) ? T[k].v : '?';
    const names1 = isSp(T[j], '{') ? fieldNames : fieldNames.slice(0, 1);
    for (const nm of names1) fieldTypes.set(nm, [...(fieldTypes.get(nm) || []), ty]);
  }
  const narrowField = new Map();
  for (const [nm, tys] of fieldTypes) if (tys.every((t) => NARROW_INT.has(t))) narrowField.set(nm, tys[0]);
  const consFields = new Map();
  for (const d of parse.data || []) for (const c of d.constructors || []) consFields.set(c.name, c.fields || []);
  // a signature's type: one narrow type (`n :: Word32`), or the narrow parameter positions of a function type
  const sigShape = (sig) => {
    // the token range of a signature is its type (the names and the `::` are not in it)
    const parts = [[]];
    let depth = 0;
    for (let i = sig.ta; i < sig.tb; i++) {
      const t = T[i];
      if (t.t === 'sp' && (t.v === '(' || t.v === '[')) depth++;
      else if (t.t === 'sp' && (t.v === ')' || t.v === ']')) depth--;
      if (depth === 0 && t.t === 'rop' && t.v === '=>') { parts.length = 0; parts.push([]); continue; }
      if (depth === 0 && t.t === 'rop' && t.v === '->') { parts.push([]); continue; }
      parts[parts.length - 1].push(t);
    }
    return parts.map((p) => (p.length === 1 && p[0].t === 'con' && NARROW_INT.has(p[0].v) ? p[0].v : null));
  };
  const allocatorOf = (e0) => {
    const e = unparen(e0);
    if (!e || e.t !== 'var' || !SIZED_ALLOCATORS.has(e.name)) return null;
    const need = SIZED_ALLOCATORS.get(e.name);
    if (need) return facts.modulesOf(e).some((m) => need.test(m)) ? e : null;
    return !e.qual && facts.topNames.has(e.name) ? null : e;
  };
  const isWiden = (e0) => { const e = unparen(e0); return !!e && e.t === 'var' && e.name === 'fromIntegral'; };
  for (const unit of facts.units) {
    const nodes = astAll(unit);
    if (!nodes.some((n) => n.t === 'var' && SIZED_ALLOCATORS.has(n.name)) || !nodes.some((n) => n.t === 'var' && n.name === 'fromIntegral')) continue;
    const narrow = new Map(); // variable -> its narrow type and how the type is known
    const accessorType = (e0) => { const e = unparen(e0); return e && e.t === 'app' && e.f && e.f.t === 'var' && narrowField.has(e.f.name) && e.args.length === 1 ? narrowField.get(e.f.name) : null; };
    const sigs = new Map();
    for (const n of nodes) if (n.t === 'sig' && Number.isFinite(n.ta)) for (const nm of n.names || []) sigs.set(nm, sigShape(n));
    for (const d of parse.decls || []) if (d.t === 'sig' && Number.isFinite(d.ta)) for (const nm of d.names || []) if (!sigs.has(nm)) sigs.set(nm, sigShape(d));
    for (const [nm, shape] of sigs) if (shape.length === 1 && shape[0]) narrow.set(nm, { type: shape[0], via: 'signature' });
    for (const n of nodes) {
      if (n.t === 'pcon' && (n.fields || []).length) {
        for (const f of n.fields) {
          if (f.wildcard) { for (const nm of consFields.get(n.con) || []) if (narrowField.has(nm) && !narrow.has(nm)) narrow.set(nm, { type: narrowField.get(nm), via: `field ${nm}` }); }
          else if (narrowField.has(f.name) && f.pat && f.pat.t === 'pvar') narrow.set(f.pat.name, { type: narrowField.get(f.name), via: `field ${f.name}` });
        }
      } else if (n.t === 'clause' && n.clause) {
        const shape = sigs.get(n.name);
        if (shape && shape.length === n.clause.pats.length + 1) n.clause.pats.forEach((p, i) => { if (shape[i] && p.t === 'pvar') narrow.set(p.name, { type: shape[i], via: 'signature' }); });
        const at = n.clause.pats.length === 0 && n.clause.rhs && !n.clause.rhs.guards ? accessorType(n.clause.rhs.body) : null;
        if (at && !narrow.has(n.name)) narrow.set(n.name, { type: at, via: 'field accessor' });
      }
    }
    // the narrow factor of a product, if it has one: a typed variable or a field read, possibly under abs / negate
    const factorOf = (e0) => {
      const e = unparen(e0);
      if (!e) return null;
      if (e.t === 'var' && !e.qual && narrow.has(e.name)) return { name: e.name, ...narrow.get(e.name) };
      const at = accessorType(e);
      if (at) return { name: e.f.name, type: at, via: 'field accessor' };
      if (e.t === 'app' && e.f && e.f.t === 'var' && /^(?:abs|negate)$/.test(e.f.name) && e.args.length === 1) return factorOf(e.args[0]);
      if (e.t === 'op' && e.op === '$' && e.l && e.l.t === 'var' && /^(?:abs|negate)$/.test(e.l.name)) return factorOf(e.r);
      if (e.t === 'neg') return factorOf(e.e);
      if (e.t === 'op' && e.op === '*') return factorOf(e.l) || factorOf(e.r);
      return null;
    };
    // a multiplication with a narrow factor, possibly inside a sum
    const narrowProduct = (e0) => {
      const e = unparen(e0);
      if (!e || e.t !== 'op') return null;
      if (e.op === '*') return factorOf(e);
      if (e.op === '+' || e.op === '-') return narrowProduct(e.l) || narrowProduct(e.r);
      return null;
    };
    // the size argument: the widening of such a product, alone or inside further arithmetic or a bounds tuple
    const widenedNarrowProduct = (e0, depth = 0) => {
      const e = unparen(e0);
      if (!e || depth > 12) return null;
      if (e.t === 'app' && isWiden(e.f) && e.args.length === 1) return narrowProduct(e.args[0]);
      if (e.t === 'op' && (e.op === '$' || e.op === '$!') && isWiden(e.l)) return narrowProduct(e.r);
      if (e.t === 'op' && (e.op === '+' || e.op === '-' || e.op === '*')) return widenedNarrowProduct(e.l, depth + 1) || widenedNarrowProduct(e.r, depth + 1);
      if (e.t === 'tuple') { for (const i of e.items || []) { const r = widenedNarrowProduct(i, depth + 1); if (r) return r; } }
      return null;
    };
    for (const n of nodes) {
      let alloc = null; let factor = null;
      if (n.t === 'app' && n.args.length >= 1 && (alloc = allocatorOf(n.f))) factor = widenedNarrowProduct(n.args[0]);
      else if (n.t === 'op' && (n.op === '$' || n.op === '$!')) {
        const l = unparen(n.l);
        if ((alloc = allocatorOf(l))) factor = widenedNarrowProduct(n.r);
        else if (l && l.t === 'op' && l.op === '.') {
          // `M.new . fromIntegral $ w * h`: the composition ends in the allocator applied to the widening
          const chain = [];
          for (let c = l; c; c = c.t === 'op' && c.op === '.' ? unparen(c.r) : null) chain.push(c.t === 'op' && c.op === '.' ? unparen(c.l) : c);
          const last = chain.length - 1;
          if (last >= 1 && isWiden(chain[last]) && (alloc = allocatorOf(chain[last - 1]))) factor = narrowProduct(n.r);
        }
      }
      if (alloc && factor) hits.push({ line: alloc.line || n.line, allocator: alloc.qual ? `${alloc.qual}.${alloc.name}` : alloc.name, factor });
    }
  }
  return hits;
}

function shapeRuleHits(file, text) {
  const wantA = SHAPE_A_HINT.test(text) && text.includes('".."');
  const wantB = SHAPE_B_HINT.test(text) && text.includes('fromIntegral') && allocatorHint(text);
  if (!wantA && !wantB) return { dotDot: [], products: [] };
  let parse;
  try { parse = parseSyntax(preprocessForSyntaxInfo(text, { file }).text); } catch { return { dotDot: [], products: [] }; }
  const facts = shapeModuleFacts(parse);
  return { dotDot: wantA ? dotDotOverSplitPath(parse, facts) : [], products: wantB ? narrowProductAllocations(parse, facts) : [] };
}

export function analyzeHaskellRules(files, opts = {}) {
  const hs = {};
  for (const [f, t] of Object.entries(files || {})) if (/\.hs$/i.test(f) && typeof t === 'string') hs[f] = t;
  const findings = [];
  const controls = [];
  const notes = [];
  // Files the rules could not finish (the file, the stage, the stack). The findings already made stand, the other files are still analysed,
  // and the caller records each as a named hole in the coverage record: a failure in one module never empties the family's result.
  const holes = [];
  if (!Object.keys(hs).length) return { findings, controls, notes, holes };

  const ir = buildHaskellIR(hs, opts.reachability || {});

  // project-level facts
  let requestLimit = null;
  for (const [file, text] of Object.entries(hs)) {
    if (/import\s+(?:qualified\s+)?Network\.Wai\.Middleware\.RequestSizeLimit\b/.test(text) || /\brequestSizeLimitMiddleware\b/.test(text)) { requestLimit = { file, line: (text.split('\n').findIndex((l) => /RequestSizeLimit|requestSizeLimitMiddleware/.test(l)) + 1) || 1 }; break; }
  }

  const requestParams = requestTextParams(ir);
  // the clock judgement follows a reading into a project helper's parameter: the helpers by qid
  const fnByQid = new Map();
  for (const fir of Object.values(ir.perFile)) for (const f of fir.functions || []) fnByQid.set(f.qid, f);
  const resolveFn = (qid) => fnByQid.get(qid) || null;
  // A ScottyM block that calls setMaxRequestBodySize bounds every body read of the application it builds: certain for a body read in the SAME
  // function (an inline route) and for a handler the block references; a block elsewhere in the project is a control whose reach is not verified
  // (the finding stays, at low, as for the wai middleware).
  const scottyLimitFns = [];
  for (const fir of Object.values(ir.perFile)) for (const fn of fir.functions) if ((fn.calls || []).some((c) => typeof c.callee === 'string' && SCOTTY_BODY_LIMIT.test(c.callee))) scottyLimitFns.push(fn);
  const scottyLimitFor = (fn) => {
    if (!scottyLimitFns.length) return null;
    if (scottyLimitFns.includes(fn)) return { certain: true, fn };
    const refs = (g) => new Set([...((g.hs && g.hs.refs) || []).map((r) => r.target), ...(g.calls || []).map((c) => c.hs && c.hs.target).filter(Boolean)]);
    const g = scottyLimitFns.find((x) => refs(x).has(fn.qid));
    return g ? { certain: true, fn: g } : { certain: false, fn: scottyLimitFns[0] };
  };

  let currentFn = null;
  const legacyMemo = new Map();
  const emit = (rule, file, line, extra = {}) => {
    const r = RULES[rule];
    const sev = extra.severity || r.severity;
    const f = {
      id: `hs-rule:${rule}:${file}:${line}`, severity: sev, file, line, vuln: extra.vuln || r.vuln, cwe: r.cwe,
      _fnQid: currentFn ? currentFn.qid : null, ...(extra.inlineCtx ? { inlineCtx: extra.inlineCtx } : {}),
      description: `${extra.vuln || r.vuln}${extra.detail ? `: ${extra.detail}` : ''}`,
      remediation: r.remediation, parser: 'HS-RULES', family: r.family,
      language: 'haskell', capability: 'sast', analysisKind: 'application', evidenceKind: 'source',
      originalLocation: { file, line, column: 0 }, snippet: snippetOf(hs[file], line),
      confidence: extra.confidence ?? 0.8, rule, ruleVersion: 1, rulesetVersion: HS_RULES_VERSION, modelVersion: HS_MODEL_VERSION,
      ...(extra.uncertainty ? { uncertainty: extra.uncertainty } : {}),
      ...(extra.modelNote ? { modelNote: extra.modelNote } : {}),
      ...(extra.evidence ? { evidence: extra.evidence } : {}),
    };
    findings.push(f);
    return f;
  };

  for (const [file, fir] of Object.entries(ir.perFile)) { try {
    const importsNetwork = (fir.imports || []).some((im) => /^Network(?:\.|$)/.test(im.module));
    // imports of obsolete primitives (type-directed use is not resolved: disclosed on the finding)
    for (const imp of fir.imports || []) {
      if (WEAK_CIPHER_MODULES.has(imp.module)) {
        emit('hs-weak-cipher', file, imp.line, { vuln: `Broken or obsolete cipher module imported (${imp.module})`, confidence: 0.6, detail: 'the cipher type is selected by type, which is not resolved: the import is the evidence', evidence: { module: imp.module } });
      }
    }
    // the two syntax-shape rules, judged per top-level binding
    currentFn = null;
    const shapes = shapeRuleHits(file, hs[file]);
    for (const h of shapes.dotDot) emit('hs-dotdot-filter-split-path', file, h.line, { confidence: 0.7, detail: 'splitPath keeps the trailing separator on every piece but the last ("a/../b" gives "a/", "../", "b"), so a piece inside the path is never equal to ".." and passes this test', evidence: { split: 'splitPath', literal: '..' } });
    for (const h of shapes.products) emit('hs-narrow-product-allocation', file, h.line, { confidence: 0.7, detail: `${h.allocator} is sized by a product that includes ${h.factor.name} (${h.factor.type}, known from its ${h.factor.via}); the multiplication wraps in ${h.factor.type} before fromIntegral widens it`, evidence: { allocator: h.allocator, factor: h.factor.name, type: h.factor.type } });
    for (const fn of fir.functions) {
      currentFn = fn;
      // A project helper the IR inlined at its call site (`digestFor (credPassword creds)` becomes the helper's body, rooted at a node with
      // `hs.inlinedFrom`) is walked here as well as in the helper itself. Every node under such a root is marked with the helper's qid, so
      // a rule that reports the same thing inside the helper can drop the call-site copy (the filter before the return).
      for (const n of Object.values(fn.cfg.nodes)) {
        for (const k of ['source', 'value', 'cond']) if (n[k]) markInlined(n[k], null, 0);
        if (Array.isArray(n.args)) for (const a of n.args) markInlined(a, null, 0);
      }
      if (fn.name.endsWith('.<module>')) continue;
      const bound = new Map();   // target var -> {callee, line}
      const sensitive = new Map(); // var -> {class:'low'|'high', hashed:boolean, line}

      const fnBase = fn.name.replace(/^.*\./, '');
      // text-typed parameters of an exported function, and every local value derived from them
      // A parameter a web framework hands to a handler IS request input wherever the handler is registered. Any other exported
      // function's text parameter is "caller-supplied" only while nothing in the analysed code calls the function: once something does,
      // its parameters take the values those callers pass (a check the taint engine makes per call), and a rule that does not follow
      // calls cannot say the text comes from outside.
      const fnHs = fn.hs || {};
      const strongParam = new Set((fnHs.paramSources || []).filter((p) => /^hs:handler-param:/.test(p.decorator || '')).map((p) => p.name));
      const entryLike = callersUnknown(fn);
      const callsIn = (e) => { const out = []; for (const x of walk(e)) if (x.kind === 'call' && typeof x.callee === 'string') out.push(x); return out; };
      // A value READ from the request inside the function (`raw <- param "page"`, `body <- strictRequestBody req`, `lookup h (requestHeaders req)`)
      // is caller-supplied text wherever the function sits: the framework's own read says who supplied it, so no parameter label is needed.
      const requestRead = (c) => { const s = sourceInfo(c.callee); return !!s && REQUEST_PROVENANCE.has(s.provenance); };
      // a parameter a caller fills with request-derived text (`requestTextParams`) is caller text here too, whatever this function's own label
      const helperParams = requestParams.get(fn.qid) || new Set();
      const derivedText = new Set([...(fnHs.textParams || []).filter((n) => strongParam.has(n) || entryLike), ...(entryLike ? (fnHs.inputParams || []) : []), ...helperParams]);
      // a framework handler parameter (`hs:handler-param:*`) IS request text, as a helper parameter a caller fills with one is
      const fromRequest = new Set([...helperParams, ...strongParam]);
      for (let round = 0; round < 8; round++) {
        let grew = false;
        for (const n of fnNodes(fn)) {
          if (n.kind !== 'assign' || !n.target || !n.source) continue;
          const nm = [...names(n.source)];
          const reads = callsIn(n.source).some(requestRead);
          if (!derivedText.has(n.target) && (reads || nm.some((x) => derivedText.has(x)))) { derivedText.add(n.target); grew = true; }
          if (!fromRequest.has(n.target) && (reads || nm.some((x) => fromRequest.has(x)))) { fromRequest.add(n.target); grew = true; }
        }
        if (!grew) break;
      }
      const mentionsText = (e) => [...names(e)].some((x) => derivedText.has(x)) || callsIn(e).some(requestRead);
      const mentionsRequest = (e) => [...names(e)].some((x) => fromRequest.has(x)) || callsIn(e).some(requestRead);
      const fnReturns = fnNodes(fn).filter((n) => n.kind === 'return' && n.value);
      const bounded = fnNodes(fn).some((n) => [n.value, n.source, ...(n.args || [])].some((e) => e && callsIn(e).some((c) => BOUNDING.test(c.callee))));

      // Values a condition in this function tests for emptiness or presence (`null ws`, `M.member k t`, `xs /= []`, a pattern match on it) and,
      // transitively, the values they were built from: a partial call on one of them is the other branch of that test.
      // A test covers a partial call only on the value it tested, not on a value SPLIT or PARSED from it afterwards: `maybe "" id (lookup h hs)`
      // proves the header is present, not that `words auth !! 1` has a second word; `isJust (decode body)` does cover `fromJust (decode body)`
      // (the same split, of the same value, is what was tested). Names are therefore followed through assignments but not into a splitting call.
      const directNames = (e) => { const out = new Set(); const visit = (x, d) => { if (!x || typeof x !== 'object' || d > 60) return; if (x.kind === 'call' && typeof x.callee === 'string' && SPLITTER.test(x.callee)) return; if (x.kind === 'ident' && x.name && !(x.hs && x.hs.functionRef)) out.add(x.name); for (const c of kids(x)) visit(c, d + 1); }; visit(e, 0); return out; };
      const splitsIn = (e) => callsIn(e).filter((x) => SPLITTER.test(x.callee)).map((x) => `${x.callee.replace(/^.*\./, '')}|${[...names(x)].sort().join(',')}`);
      const assignSources = new Map();
      for (const n of fnNodes(fn)) if (n.kind === 'assign' && n.target && n.source) assignSources.set(n.target, [...(assignSources.get(n.target) || []), ...directNames(n.source)]);
      const withOrigins = (seed) => { const out = new Set(seed); const queue = [...seed]; while (queue.length) { const v = queue.pop(); for (const o of assignSources.get(v) || []) if (!out.has(o)) { out.add(o); queue.push(o); } } return out; };
      const testedVars = new Set();
      const testedSplits = new Set();
      // the first line each variable is tested on: a test AFTER a partial call (`cmd = head parts` at line 25, `[_, a, b] <- parts` at 27) does not
      // protect it, so `isTested` takes the call's line
      const testedAt = new Map();
      let testLine = null;
      const testedAdd = (nm) => { testedVars.add(nm); if (Number.isFinite(testLine) && !(testedAt.has(nm) && testedAt.get(nm) <= testLine)) testedAt.set(nm, testLine); };
      for (const n of fnNodes(fn)) {
        if (n.kind !== 'if' || !n.cond) continue;
        testLine = n.line;
        for (const x of walk(n.cond)) {
          if (x.kind === 'call' && typeof x.callee === 'string' && EMPTINESS_CHECK.test(x.callee)) { for (const nm of directNames(x)) testedAdd(nm); for (const s of splitsIn(x)) testedSplits.add(s); }
          if (x.kind === 'binary' && ['==', '/=', '!='].includes(x.op) && [x.left, x.right].some((side) => side && side.kind === 'array' && side.elements.length === 0)) for (const nm of directNames(x)) testedAdd(nm);
        }
      }
      // `case length xs of 3 -> ..`, `if length xs == 3`: a comparison of the list's LENGTH with a number is a test of the list (the IR lowers the
      // case alternative to an equality on the scrutinee variable, so the length call sits behind an assignment).
      const lengthVars = new Set();
      const lengthSrc = new Map();   // the length call itself, so the expression it measures can be read back (a split has no direct name)
      for (const n of fnNodes(fn)) if (n.kind === 'assign' && n.target && n.source && n.source.kind === 'call' && typeof n.source.callee === 'string' && LENGTH_CALL.test(n.source.callee)) { lengthVars.add(n.target); lengthSrc.set(n.target, n.source); }
      // The conditions this function tests: every `if`, plus the first argument of `when` / `unless` / `guard` wherever the call sits
      // (`when (length xs > 2) (putStrLn (xs !! 2))` is a guard written as a combinator, not an `if` node).
      const condExprs = [];
      for (const n of fnNodes(fn)) {
        if (n.kind === 'if' && n.cond) condExprs.push(Object.assign(Object.create(null), { cond: n.cond, line: n.line }));
        for (const ex of [n.value, n.source, ...(n.args || [])]) if (ex) for (const x of walk(ex)) if (x.kind === 'call' && typeof x.callee === 'string' && COND_COMBINATOR.test(x.callee) && x.args && x.args[0]) condExprs.push(Object.assign(Object.create(null), { cond: x.args[0], line: n.line }));
      }
      for (const ce of condExprs) {
        const cond = ce.cond; testLine = ce.line;
        for (const x of walk(cond)) {
          // `case length xs of 3 -> ..`: the IR lowers a literal alternative to a `<match>` on the scratch variable holding the length, so the
          // alternative runs only for lists of that length (IHP `renderDefaultWithoutType`: `case length (splitOn "'" s) of 3 -> .. !! 1`).
          if (x.kind === 'call' && x.callee === '<match>') {
            for (const a of x.args || []) {
              // the list measured is named, or is a split expression (`T.splitOn "'" input`), which the rule tracks by its own signature
              const measured = a && a.kind === 'ident' && lengthVars.has(a.name) ? lengthSrc.get(a.name) : a && a.kind === 'call' && typeof a.callee === 'string' && LENGTH_CALL.test(a.callee) ? a : null;
              if (!measured) continue;
              for (const nm of directNames(measured)) testedAdd(nm);
              for (const s of splitsIn(measured)) testedSplits.add(s);
            }
            continue;
          }
          if (x.kind === 'call' && typeof x.callee === 'string' && EMPTINESS_CHECK.test(x.callee)) {
            for (const nm of directNames(x)) testedAdd(nm);
            for (const s of splitsIn(x)) testedSplits.add(s);
            // `case length xs of 3 -> ..`: the match is on a scratch variable holding the length; the list behind it is what was tested
            for (const a of x.args || []) if (a && a.kind === 'ident' && lengthVars.has(a.name)) for (const nm of assignSources.get(a.name) || []) testedAdd(nm);
          }
          if (x.kind !== 'binary' || !['==', '/=', '!='].includes(x.op)) continue;
          for (const side of [x.left, x.right]) {
            if (side && side.kind === 'call' && typeof side.callee === 'string' && LENGTH_CALL.test(side.callee)) for (const nm of directNames(side)) testedAdd(nm);
            if (side && side.kind === 'ident' && lengthVars.has(side.name)) for (const nm of assignSources.get(side.name) || []) testedAdd(nm);
          }
        }
      }
      const localBindings = new Set(fnNodes(fn).filter((n) => n.kind === 'assign' && typeof n.target === 'string').map((n) => n.target));
      const testedAll = withOrigins(testedVars);
      // An irrefutable constructor pattern on a value parsed from caller text: `let Just order = decode (msgBody msg)` lowers to a member read
      // `order = $p.Just.0` with no `<match>` on `$p` anywhere in the function (a `case` with a `Nothing` alternative has one); one malformed
      // payload raises an uncaught exception, the same failure `fromJust` would.
      // A `<match>` names the scrutinee as a variable (a `case` alternative) or as the lowered expression itself (a pattern guard, `| Just x <- f t`):
      // the pattern-bound temporary is matched when its own source is that expression. A comprehension generator's pattern filters instead of
      // failing (`hs.generator` on the element read), so a value read from one is not a crash either.
      const matchedVars = new Set(); const matchedExprs = new Set();
      for (const ce of condExprs) for (const x of walk(ce.cond)) if (x.kind === 'call' && x.callee === '<match>') for (const a of x.args || []) { if (a && a.kind === 'ident') matchedVars.add(a.name); else if (a) matchedExprs.add(JSON.stringify(a)); }
      const sourceOf = new Map(); for (const n of fnNodes(fn)) if (n.kind === 'assign' && n.target && n.source && !sourceOf.has(n.target)) sourceOf.set(n.target, n.source);
      const fromGenerator = (e, d = 0) => !!e && d < 6 && ((e.kind === 'member' && e.hs && e.hs.generator) || (e.kind === 'member' && fromGenerator(e.object, d + 1)) || (e.kind === 'ident' && fromGenerator(sourceOf.get(e.name), d + 1)));
      for (const n of fnNodes(fn)) {
        if (n.kind !== 'assign' || !n.source || n.source.kind !== 'member' || !/^(?:Just|Right|Left)\.\d+$/.test(String(n.source.prop || ''))) continue;
        const obj = n.source.object;
        if (!obj || obj.kind !== 'ident' || matchedVars.has(obj.name)) continue;
        const bound = sourceOf.get(obj.name);
        if (bound && matchedExprs.has(JSON.stringify(bound))) continue;
        if (fromGenerator(obj)) continue;
        if (!derivedText.has(obj.name) && ![...withOrigins(new Set([obj.name]))].some((v) => derivedText.has(v))) continue;
        emit('hs-partial-function-on-input', file, n.line, { detail: `an irrefutable \`${n.source.prop.replace(/\.\d+$/, '')}\` pattern on a value parsed from caller text`, evidence: { partial: 'irrefutable-pattern', constructor: n.source.prop.replace(/\.\d+$/, '') } });
      }
      // `head (x : xs)`, `last (xs ++ [x])`, `head [a, b]`: the list has at least one element, so the call is total (real code: xmonad's `last (["Root"] ++ ..)`).
      const nonEmptyList = (e) => {
        if (!e || typeof e !== 'object') return false;
        if (e.kind === 'array') return !!(e.hs && e.hs.cons) || (!(e.hs && (e.hs.tuple || e.hs.con || e.hs.range)) && (e.elements || []).length > 0);
        if (e.kind === 'binary' && e.hs && e.hs.concat) return nonEmptyList(e.left) || nonEmptyList(e.right);
        if (e.kind === 'call' && typeof e.callee === 'string' && NONEMPTY_RESULT.test(e.callee)) return true;
        // a qualifier two modules share (`import qualified Data.Text as T` beside `Data.Text.Encoding as T`, PostgREST): the call is one of the
        // candidates; accepted when a candidate is in the set and every candidate is that module or one of its submodules (one family), never
        // when a candidate could be another package's `split` (the ByteString one returns `[]`)
        if (e.kind === 'call' && e.hs && Array.isArray(e.hs.candidates) && e.hs.candidates.length) {
          const hit = e.hs.candidates.find((q) => NONEMPTY_RESULT.test(q));
          if (hit) { const fam = hit.replace(/\.[^.]+$/, ''); if (e.hs.candidates.every((q) => q === hit || q.startsWith(fam + '.'))) return true; }
        }
        return false;
      };
      // `skip`: the variable the partial call's own result is bound to (`cmd = head parts`): a test on a value derived from the RESULT
      // (`case cmd of "ASSIGN" -> ..`) says nothing about the list the call takes apart, so the origins of a tested value stop there
      const withOriginsSkip = (seed, skip) => { const out = new Set(seed); const queue = [...seed]; while (queue.length) { const v = queue.pop(); if (v === skip) continue; for (const o of assignSources.get(v) || []) if (!out.has(o)) { out.add(o); queue.push(o); } } return out; };
      const isTested = (args, skip = null, atLine = null) => {
        if (args.some((a) => splitsIn(a).some((s) => testedSplits.has(s)))) return true;
        const mine = withOrigins([...args.flatMap((a) => [...directNames(a)])]);
        const before = Number.isFinite(atLine) ? new Set([...testedVars].filter((v) => !testedAt.has(v) || testedAt.get(v) <= atLine)) : testedVars;
        const tested = skip || before !== testedVars ? withOriginsSkip(before, skip) : testedAll;
        for (const v of mine) if (tested.has(v) && derivedText.has(v)) return true;
        return false;
      };

      // A relational test against a number or a length (`total >= limit`, `size <= 65536`) in this function: the evidence that a read or a body is capped.
      const hasSizeTest = fnNodes(fn).some((n) => n.kind === 'if' && n.cond && [...walk(n.cond)].some((x) => x.kind === 'binary' && RELATIONAL.has(x.op)));
      // The values a relational test in this function compares with something (`n > maxBatch`, `count <= 100`): a count one of them sizes is bounded
      // by that test (the direction is not judged; a test that only rejects negatives still counts, which errs toward silence).
      const sizeTestedVars = new Set();
      // ... and the EXPRESSIONS it compares (`copies job > maxCopies`: a record field), by structure, so `[1 .. copies job]` is bounded by that test;
      // a `when`/`unless` condition is a test too (`when (n > limit) $ throwError ..`)
      const sizeTestedExprs = new Set();
      const sizeConds = [];
      for (const n of fnNodes(fn)) {
        if (n.kind === 'if' && n.cond) sizeConds.push(n.cond);
        if (n.kind === 'call' && /(?:^|\.)(?:when|unless)$/.test(String(n.callee || '')) && n.args && n.args[0]) sizeConds.push(n.args[0]);
        for (const root of [n.value, n.source, ...(n.args || [])]) if (root) for (const x of walk(root)) if (x.kind === 'call' && /(?:^|\.)(?:when|unless)$/.test(String(x.callee || '')) && x.args && x.args[0]) sizeConds.push(x.args[0]);
      }
      for (const cond of sizeConds) for (const x of walk(cond)) if (x.kind === 'binary' && RELATIONAL.has(x.op)) { for (const nm of names(x)) sizeTestedVars.add(nm); for (const side of [x.left, x.right]) if (side && (side.kind === 'member' || side.kind === 'call')) sizeTestedExprs.add(JSON.stringify(side)); }
      const sizeTestedExpr = (e) => [...walk(e)].some((x) => (x.kind === 'member' || x.kind === 'call') && sizeTestedExprs.has(JSON.stringify(x)));
      // scotty-cookie's `makeSimpleCookie`/`setSimpleCookie` as the BASE of a record update that sets the attributes
      // (`(makeSimpleCookie "session" tok) { setCookieHttpOnly = True, setCookieSecure = True }`): the update is the cookie, judged by its own rule
      const updatedCookieCalls = new Set();
      for (const n of fnNodes(fn)) for (const root of [n.value, n.source, n.cond, ...(n.args || [])]) if (root) for (const x of walk(root)) {
        if (x.kind !== 'union' || !Array.isArray(x.branches) || x.branches.length !== 2) continue;
        const [base, upd] = x.branches;
        if (base && base.kind === 'call' && upd && upd.kind === 'object' && upd.hs && upd.hs.update && Array.isArray(upd.props)) updatedCookieCalls.add(base);
      }
      const readsRequestLength = fnNodes(fn).some((n) => [n.value, n.source, n.cond, ...(n.args || [])].some((ex) => ex && [...walk(ex)].some((x) => (x.kind === 'ident' && REQUEST_LENGTH.has(x.name)) || (x.kind === 'call' && REQUEST_LENGTH.has(x.callee)))));
      const waiSizeChecked = fnNodes(fn).some((n) => [n.value, n.source, n.cond, ...(n.args || [])].some((ex) => ex && callsIn(ex).some((x) => WAI_SIZE_CHECK.test(x.callee))));
      const sizeChecked = (hasSizeTest && readsRequestLength) || waiSizeChecked;
      // One predictable-random finding per function: a clock reading that seeds a generator in a token-shaped function is a single flaw,
      // however many of its steps (the clock, the seed, the generator) the rule can see.
      let randomEmitted = false;
      const emitRandom = (line, extra) => { if (randomEmitted) return; randomEmitted = true; emit('hs-predictable-random', file, line, extra); };

      // The names this function binds from a path producer (`pwd <- getCurrentDirectory`, under `liftIO`/`pure` or not): paths, whatever they are called.
      const pathBound = new Set();
      for (const n of fnNodes(fn)) {
        if (n.kind !== 'assign' || typeof n.target !== 'string' || !n.source) continue;
        let root = n.source; for (let i = 0; i < 6 && root && root.kind === 'call' && typeof root.callee === 'string' && /(?:^|\.)(?:liftIO|pure|return|lift)$/.test(root.callee) && (root.args || []).length === 1; i++) root = root.args[0];
        if (root && ((root.kind === 'call' && PATH_PRODUCERS.has(root.callee)) || (root.kind === 'ident' && PATH_PRODUCERS.has(root.name)))) pathBound.add(n.target);
      }
      // The names this function tests as a Bool (`if accepted`, `when accepted`, `unless ok`): a yes/no answer, whatever it was computed from.
      const condIdents = new Set();
      for (const n of fnNodes(fn)) {
        if (n.kind === 'if' && n.cond && n.cond.kind === 'ident') condIdents.add(n.cond.name);
        for (const root of [n.value, n.source, n.cond, ...(n.args || [])]) if (root) for (const x of walk(root)) if (x.kind === 'call' && typeof x.callee === 'string' && COND_COMBINATOR.test(x.callee) && x.args && x.args[0] && x.args[0].kind === 'ident') condIdents.add(x.args[0].name);
      }
      const seeds = (e) => { for (const n of names(e)) if (!pathBound.has(n) && SENSITIVE.test(n.replace(/^\./, ''))) return n.replace(/^\./, ''); return null; };
      // A parameter whose declared type is a record of this project with a credential or card field (`Card { cardNumber, cardCvv }`), written
      // to a log WHOLE: `show card`, or the value spliced into the message. Handed to any other function (`masked card`) it is that function's
      // result that is logged, which is judged by the names it carries, not here.
      const sensitiveRecords = new Map((fnHs.recordParams || []).filter((r) => (r.fields || []).some((x) => SENSITIVE.test(x))).map((r) => [r.name, r]));
      const FORMAT_WHOLE = /(?:^|\.)(?:show|tshow|showt|pack|unpack|encode|toJSON|encodeUtf8|decodeUtf8|fromStrict|toStrict|toLazyText|fromString|toString|displayShow|pShow|ppShow|textDisplay|toLogStr|logStr)$/;
      const wholeRecord = (arg) => {
        if (!sensitiveRecords.size) return null;
        let found = null;
        const visit = (e, d) => {
          if (!e || typeof e !== 'object' || d > 40 || found) return;
          if (e.kind === 'ident' && sensitiveRecords.has(e.name)) { const r = sensitiveRecords.get(e.name); found = { name: e.name, type: r.type, field: (r.fields || []).find((x) => SENSITIVE.test(x)) }; return; }
          if (e.kind === 'binary') { visit(e.left, d + 1); visit(e.right, d + 1); return; }
          if (e.kind === 'call' && typeof e.callee === 'string') { if (FORMAT_WHOLE.test(e.callee)) for (const a of e.args || []) visit(a, d + 1); return; }
          if (e.kind === 'array') { for (const a of e.elements || []) visit(a, d + 1); return; }
          if (e.hs && e.hs.inner) visit(e.hs.inner, d + 1);
        };
        visit(arg, 0);
        return found;
      };

      // pass over nodes in program order
      for (const node of fnNodes(fn)) {
        const exprs = [];
        if (node.kind === 'assign' && node.source) exprs.push(node.source);
        if (node.kind === 'return' && node.value) exprs.push(node.value);
        if (node.kind === 'call') exprs.push({ kind: 'call', callee: node.callee, args: node.args || [], line: node.line });
        if (node.kind === 'if' && node.cond) exprs.push(node.cond);

        for (const root of exprs) {
          for (const e of walk(root)) {
            // an enumeration up to a parsed caller count, `[1 .. count]` handed to `mapM`/`forM`/`replicateM`: an allocation (and a loop) the caller sizes
            if (e.kind === 'array' && e.hs && e.hs.range && Array.isArray(e.elements) && e.elements.length >= 2) {
              const bound = e.elements[e.elements.length - 1];
              if (bound && mentionsText(bound) && mentionsRequest(bound) && !callsIn(bound).some((x) => CLAMPS.test(x.callee)) && !sizeTestedExpr(bound) && ![...names(bound)].some((v) => sizeTestedVars.has(v))) emit('hs-unbounded-allocation', file, node.line, { detail: 'an enumeration sized by parsed caller text', evidence: { allocator: 'enumFromTo' } });
              continue;
            }
            if (e.kind === 'ident') {
              if (e.name === 'Crypto.Cipher.Types.nullIV') emit('hs-static-iv', file, node.line, { vuln: 'Static IV (nullIV)', detail: 'nullIV is a constant all-zero IV' });
              // a clock reading used as the value of a security-shaped function (a "nonce" that is the time)
              if (TIME_SOURCES.has(e.name) && SECURITY_FN.test(fnBase) && !clockOnlyInTimeArithmetic(fn, node, e, resolveFn)) emitRandom(node.line, { vuln: 'Clock value used as a security value', detail: `${e.name} feeds \`${fnBase}\``, evidence: { function: fnBase, source: e.name } });
              // a generator named as the whole value of a security-shaped action (`newCsrfToken = randomIO`): no call is written, the name is the call
              if (RANDOM_CALLS.has(e.name) && SECURITY_FN.test(fnBase) && !(e.hs && e.hs.functionRef)) emitRandom(node.line, { detail: `${e.name} feeds \`${fnBase}\``, evidence: { function: fnBase, source: e.name } });
              if (INPUT_READS.has(e.name) && !bounded && readsOutsideInput(fn, e.name, [], importsNetwork)) emit('hs-unbounded-input-read', file, node.line, { detail: `${e.name} reads everything`, confidence: 0.6 });
              continue;
            }
            // a Set-Cookie header written by hand: `(hSetCookie, "session_id=" <> sid <> "; Path=/")`, or handed to a framework's header
            // setter: Scotty `setHeader "Set-Cookie" ("session=" <> tok <> "; Path=/")`, Spock `setHeader`, Yesod `addHeader`
            let cookiePair = null;
            if (e.kind === 'array' && e.hs && e.hs.tuple && e.elements.length === 2) cookiePair = e.elements;
            else if (e.kind === 'call' && typeof e.callee === 'string' && /(?:^|\.)(?:setHeader|addHeader|setResponseHeader|modifyHeader)$/.test(e.callee) && (e.args || []).length >= 2) cookiePair = [e.args[0], e.args[1]];
            if (cookiePair) {
              const [k, v] = cookiePair;
              const isSetCookie = k && ((k.kind === 'ident' && SET_COOKIE_HEADER.has(k.name)) || (k.kind === 'literal' && /^set-cookie$/i.test(String(k.value))) || (k.kind === 'call' && /(?:^|\.)(?:pack|fromString)$/.test(k.callee || '') && k.args && k.args[0] && k.args[0].kind === 'literal' && /^set-cookie$/i.test(String(k.args[0].value))));
              if (isSetCookie && v) {
                const text = literalTextOf(v);
                const nm = /^\s*([^=;\s]+)\s*=/.exec(text);
                const sessionLike = !nm || SESSION_COOKIE.test(nm[1]);
                const secure = /;\s*Secure\b/i.test(text); const httpOnly = /;\s*HttpOnly\b/i.test(text) || (!!nm && XSRF_COOKIE.test(nm[1]));   // an XSRF cookie is readable by design
                // an attribute string that is not written here (a rendered cookie value) cannot be judged: only a cookie whose text is visible is
                // a header value that is entirely constant text (`authn=0` written to clear a login) carries no per-user credential
                if (text && sessionLike && !isLiteralLike(v) && !constantConcat(v) && (!secure || !httpOnly)) emit('hs-insecure-cookie', file, e.line || node.line, { detail: `${!httpOnly ? 'HttpOnly missing' : ''}${!httpOnly && !secure ? ', ' : ''}${!secure ? 'Secure missing' : ''}`, evidence: { httpOnly, secure, cookie: nm ? nm[1] : null } });
              }
            }
            if (e.kind === 'object' && e.hs && e.hs.update && Array.isArray(e.props)) {
              const prop = (k) => e.props.find((p) => p && p.key === k);
              // servant-auth: `cookieIsSecure = NotSecure` sends the session cookie over plain HTTP too
              const secureSetting = prop('cookieIsSecure');
              if (secureSetting && secureSetting.value && /(?:^|\.)NotSecure$/.test(String(secureSetting.value.value || secureSetting.value.name || '')) && (fir.imports || []).some((im) => im.module === 'Servant.Auth.Server')) {
                emit('hs-insecure-cookie', file, e.line || node.line, { vuln: 'Session cookie sent without the Secure attribute', detail: 'cookieIsSecure = NotSecure', evidence: { setting: 'cookieIsSecure', value: 'NotSecure' } });
              }
              if (prop('setCookieName')) {
                const nm = prop('setCookieName').value;
                // a cookie whose name is one of THIS function's parameters (`makeSimpleCookie n v = defaultSetCookie { setCookieName = T.encodeUtf8 n ..}`)
                // is a helper's definition: the call that passes a session name is the site to report (the helper-call path below does), not the builder
                const nameRoot = (x, d = 0) => (x && x.kind === 'call' && typeof x.callee === 'string' && /(?:^|\.)(?:encodeUtf8|decodeUtf8|pack|unpack|toStrict|fromStrict|cs|fromString|toString)$/.test(x.callee) && (x.args || []).length === 1 && d < 4 ? nameRoot(x.args[0], d + 1) : x);
                const root = nameRoot(nm);
                if (root && root.kind === 'ident' && Array.isArray(fn.params) && fn.params.includes(root.name)) continue;
                const sessionLike = !nm || nm.kind !== 'literal' || SESSION_COOKIE.test(String(nm.value));
                const isTrue = (p) => p && p.value && ((p.value.kind === 'literal' && /^true$/i.test(String(p.value.value))) || (p.value.kind === 'ident' && /\.True$/.test(p.value.name)));
                // an XSRF double-submit cookie is READ by the page's script and sent back in a header: HttpOnly would break it, so its absence is
                // the design (servant-auth-server's `xsrfCookieName` cookie); Secure still applies. Decided from the cookie's name, which is the
                // protocol's own identifier here.
                // An attribute's state: `true`, `false` (an explicit False, or absent), or `configured` (set from an expression the rule cannot
                // evaluate, servant-auth-server's `case cookieIsSecure cookieSettings of ..`). Configured is not missing: the attribute IS set, by
                // the deployment; it is reported at `info` as unjudged, never as a vulnerability (the NotSecure setting has its own rule above).
                // `inherited`: the update decorates a record it was HANDED (a parameter, a call's result), so a field it leaves alone was set by
                // whoever built it (servant-auth-server applies Secure in one helper and HttpOnly in another); only a record built from a default
                // (`def { .. }`) has "absent" meaning "not set".
                const isFalse = (v) => !!v && ((v.kind === 'literal' && /^false$/i.test(String(v.value))) || (v.kind === 'ident' && /(?:^|\.)False$/.test(String(v.name || ''))));
                const freshBase = !e.hs.base || /(?:^|\.)(?:def|defaultSetCookie|mempty)$/.test(String(e.hs.base)) || e.hs.base === 'object';
                const attr = (k) => { const p = prop(k); if (!p || !p.value) return freshBase ? 'false' : 'inherited'; if (isTrue(p)) return 'true'; if (isFalse(p.value)) return 'false'; return 'configured'; };
                const httpOnlyState = xsrfNamed(nm) ? 'true' : attr('setCookieHttpOnly'); const secureState = attr('setCookieSecure');
                const httpOnly = httpOnlyState === 'true'; const secure = secureState === 'true';
                const named = (state) => [httpOnlyState === state ? 'HttpOnly' : null, secureState === state ? 'Secure' : null].filter(Boolean);
                const missing = named('false'); const configured = named('configured'); const inherited = named('inherited');
                // a constant value (`setCookieValue = ""`, the cookie being cleared) carries no per-user credential, as in the header-string form
                const valueConstant = !!prop('setCookieValue') && !!prop('setCookieValue').value && prop('setCookieValue').value.kind === 'literal';
                const evidence = { httpOnly, secure, sameSite: !!prop('setCookieSameSite'), configured, inherited };
                if (sessionLike && !valueConstant && missing.length) {
                  emit('hs-insecure-cookie', file, node.line, { detail: `${missing.join(' missing, ')} missing`, evidence });
                } else if (sessionLike && !valueConstant && (configured.length || inherited.length)) {
                  const parts = [configured.length ? `${configured.join(', ')} set from configuration, not judged` : null, inherited.length ? `${inherited.join(', ')} set elsewhere, not judged` : null].filter(Boolean);
                  emit('hs-insecure-cookie', file, node.line, { severity: 'info', detail: parts.join('; '), evidence });
                }
              }
              continue;
            }
            // Snap's `Cookie { cookieName = .., cookieSecure = False, cookieHttpOnly = False }` built by hand (`addResponseCookie` sends it): the record
            // names both attributes, so a False (or an absent one) is the cookie's state, in whichever function builds it
            if (e.kind === 'object' && e.hs && e.hs.con === 'Cookie' && Array.isArray(e.props) && (fir.imports || []).some((im) => /^Snap\.(?:Core|Types|Internal\.Http\.Types)$/.test(im.module))) {
              const prop = (k) => e.props.find((p) => p && p.key === k);
              const isTrueV = (p) => p && p.value && ((p.value.kind === 'literal' && /^true$/i.test(String(p.value.value))) || (p.value.kind === 'ident' && /\.True$/.test(p.value.name)));
              const nm = prop('cookieName') && prop('cookieName').value;
              const sessionLike = !nm || nm.kind !== 'literal' || SESSION_COOKIE.test(String(nm.value));
              const valueConstant = !!prop('cookieValue') && !!prop('cookieValue').value && prop('cookieValue').value.kind === 'literal';
              const missing = [isTrueV(prop('cookieHttpOnly')) ? null : 'HttpOnly', isTrueV(prop('cookieSecure')) ? null : 'Secure'].filter(Boolean);
              if (sessionLike && !valueConstant && missing.length) emit('hs-insecure-cookie', file, e.line || node.line, { detail: `${missing.join(' missing, ')} missing`, evidence: { httpOnly: !missing.includes('HttpOnly'), secure: !missing.includes('Secure'), record: 'Snap.Core.Cookie' } });
              continue;
            }
            // TLS certificate validation switched off, by constructor
            if (e.hs && e.hs.con) {
              const importsFrom = (mods) => (fir.imports || []).some((im) => mods.includes(im.module));
              if (e.hs.con === 'TLSSettingsSimple' && importsFrom(['Network.Connection', 'Network.Connection.Types'])) {
                const positional = e.kind === 'array' && isTrueLit(e.elements[0]);
                const named = e.kind === 'object' && (e.props || []).some((p) => p && p.key === 'settingDisableCertificateValidation' && isTrueLit(p.value));
                if (positional || named) emit('hs-tls-validation-disabled', file, e.line || node.line, { detail: 'TLSSettingsSimple with settingDisableCertificateValidation = True', evidence: { setting: 'settingDisableCertificateValidation' } });
              }
              if (e.hs.con === 'VerifyNone' && e.kind === 'literal' && importsFrom(['OpenSSL.Session'])) emit('hs-tls-validation-disabled', file, e.line || node.line, { detail: 'OpenSSL verification mode VerifyNone', evidence: { mode: 'VerifyNone' } });
            }
            // `xs !! n` raises on a short list: a partial function, written as an operator, applied to caller-supplied text
            // (an INDEX from caller text is the same flaw, `list !! tableId`: out of range raises; a relational test on the index in this function covers it)
            if (e.kind === 'binary' && e.op === '!!' && e.left && e.right) {
              const listText = mentionsText(e.left) && !isTested([e.left]);
              const indexText = !listText && mentionsText(e.right) && !isTested([e.right]) && ![...names(e.right)].some((v) => sizeTestedVars.has(v));
              if (listText || indexText) {
                emit('hs-partial-function-on-input', file, e.line || node.line, { detail: listText ? '!! on a caller-supplied list' : '!! with a caller-supplied index', evidence: { partial: '!!' }, inlineCtx: e.hs && e.hs.inlineCtx });
                continue;
              }
            }
            if (e.kind !== 'call' || typeof e.callee !== 'string') continue;
            const c = e.callee;
            const line = e.line || node.line;
            const args = e.args || [];

            // blaze's / lucid's raw insertion over a STORED value (a record field of something loaded): the text lands in the page unescaped.
            // Markup the program rendered itself (a call's result, a literal, constant text) is what the raw form is for, and a bare parameter
            // handed on is a wrapper's definition (IHP's own `toHtmlRaw mHtml = .. Lucid2.toHtmlRaw`), whose callers decide.
            if (RAW_HTML.has(c) && args[0] && args[0].kind === 'member' && !isLiteralLike(args[0]) && !constantConcat(args[0])) {
              emit('hs-raw-html-insertion', file, line, { confidence: 0.6, detail: `${c} of field \`${args[0].prop}\``, evidence: { insertion: c } });
            }
            // scotty-cookie's helpers build a cookie that carries neither Secure nor HttpOnly
            if ((c === 'Web.Scotty.Cookie.setSimpleCookie' || c === 'Web.Scotty.Cookie.makeSimpleCookie') && args[0] && !updatedCookieCalls.has(e)) {
              const nm = args[0];
              // A name that is a PARAMETER of this function is decided by the caller: the function is itself a cookie helper
              // (scotty's own `setSimpleCookie n v`, `deleteCookie c`), and the call that passes a session name is the site to report.
              const ownParam = nm.kind === 'ident' && Array.isArray(fn.params) && fn.params.includes(nm.name);
              if (!ownParam && (nm.kind !== 'literal' || SESSION_COOKIE.test(String(nm.value)))) emit('hs-insecure-cookie', file, line, { detail: 'HttpOnly missing, Secure missing', evidence: { httpOnly: false, secure: false, helper: c } });
            }
            // a socket read repeated by a recursive loop, with no size test anywhere in it, where the loop CARRIES what it read: an argument of the
            // recursive call is built from the read's result (`slurp conn (acc <> chunk)`). A loop that handles each chunk and recurses with the socket
            // alone (`talk conn = do msg <- recv conn 1024; ..; talk conn`, keter's REPL) holds one chunk at a time, bounded by the read's own size.
            // Not seen: an accumulation through a mutable cell or a helper, which keeps the finding only when the chunk is passed on.
            if (SOCKET_READS.has(c) && !hasSizeTest && !bounded && fn.calls.some((x) => x.callee === fn.name && x.hs && x.hs.target === fn.qid) && loopCarriesRead(fn, e)) {
              emit('hs-unbounded-input-read', file, line, { detail: `${c} is repeated by a loop that never compares the amount read with a limit`, confidence: 0.6, evidence: { read: c, loop: fnBase } });
            }
            // TLS certificate validation switched off
            // a signing/encryption secret that is a constant in the source
            if (SECRET_KEY_CALLS.has(c) && args[0] && isLiteralLike(args[0]) && !(args[0].kind === 'literal' && String(args[0].value).length < 8)) emit('hs-hardcoded-secret', file, line, { detail: `${c} given a constant`, confidence: 0.85, evidence: { call: c } });
            // weak hash
            // `hash x :: Digest MD5` / `hashlazy x :: Digest SHA1`: the digest is chosen by the type annotation (haskell-syntax.js keeps a
            // `Digest <algo>` annotation as a `typed` node; haskell-ir.js stamps `hs.digest` on the call).
            if (WEAK_HASH_CALLS.has(c) || (c === 'Crypto.Hash.hashWith' && args[0] && args[0].kind === 'literal' && WEAK_ALGO_CONS.has(args[0].value)) || (ANY_HASH_CALLS.has(c) && e.hs && e.hs.digest && WEAK_ALGO_CONS.has(e.hs.digest))) {
              const pw = args.some((a) => [...names(a)].some((n) => PASSWORD_VAR.test(n)));
              // MD5 and SHA-1 are broken for collision and preimage resistance, which only matters where an attacker gains from a
              // collision: a digest that is VERIFIED (compared with an expected value), that authenticates or signs, that hashes a
              // secret, or that is a credential. A digest that only NAMES something (a file name, a cache key, a bookmark, an ETag) is
              // an identifier, and a hash helper handed on to callers says nothing about its use: neither is a finding.
              if (!pw) {
                const use = weakDigestUse(fn, node, e, args, fnBase);
                // The API identity is always reported (a reviewer wants to know where MD5/SHA-1 is computed); it is a vulnerability
                // finding only where a use that depends on the hash's strength is visible. Otherwise it is an `info` note.
                if (use.length) emit('hs-weak-hash', file, line, { detail: `${c}: ${use.join('; ')}`, evidence: { call: c, use } });
                else emit('hs-weak-hash', file, line, { severity: 'info', confidence: 0.4, detail: `${c}: no use that depends on the digest's collision or preimage resistance is visible (it may only name or key something)`, evidence: { call: c, use: [] } });
              }
            }
            // password hashed with a fast hash
            // (a hash call the IR inlined from a project helper, `digestFor (credPassword creds)` at the comparison, is reported once, in the helper)
            if (ANY_HASH_CALLS.has(c) && !STRONG_KDF.test(c) && !(e.hs && e.hs.inlinedFrom) && args.some((a) => [...names(a)].some((n) => PASSWORD_VAR.test(n.replace(/^\./, ''))))) {
              if (!(e.hs && e.hs.inlineCtx) && legacyVerifierOnly(fn, ir, legacyMemo)) {
                emit('hs-fast-password-hash', file, line, { severity: 'info', confidence: 0.5, detail: `${c} applied to a password-shaped value, in a function used only to verify hashes made before a migration (every use of it is an equality, beside a password KDF): re-hash with the KDF at the next successful login and remove it once no stored hash needs it`, inlineCtx: e.hs && e.hs.inlineCtx, evidence: { legacyVerifier: true } });
              } else {
                emit('hs-fast-password-hash', file, line, { detail: `${c} applied to a password-shaped value`, inlineCtx: e.hs && e.hs.inlineCtx });
              }
            }
            if (PBKDF2_CALLS.has(c)) {
              // `Parameters 10 32` written positionally: the first field of cryptonite's `Parameters` is `iterCounts`
              for (const a of args) for (const x of walk(a)) if (x.kind === 'array' && x.hs && x.hs.con === 'Parameters' && x.elements && x.elements[0] && x.elements[0].kind === 'literal' && typeof x.elements[0].value === 'number' && x.elements[0].value < 10000) {
                emit('hs-pbkdf2-low-iterations', file, line, { detail: `iterCounts = ${x.elements[0].value}`, evidence: { iterations: x.elements[0].value, threshold: 10000 } });
              }
              for (const a of args) for (const x of walk(a)) if (x.kind === 'object') for (const p of x.props || []) if (p.key === 'iterCounts' && p.value && p.value.kind === 'literal' && typeof p.value.value === 'number' && p.value.value < 10000) {
                emit('hs-pbkdf2-low-iterations', file, line, { detail: `iterCounts = ${p.value.value}`, evidence: { iterations: p.value.value, threshold: 10000 } });
              }
            }
            // cipher mode / IV
            if (ECB_CALLS.has(c)) emit('hs-ecb-mode', file, line, { detail: c });
            if (IV_CALLS.has(c) && args[0] && isLiteralLike(args[0])) emit('hs-static-iv', file, line, { detail: `${c} of a constant value` });
            // randomness bound to a security-shaped name
            if (RANDOM_CALLS.has(c) && node.kind === 'assign' && (SECURITY_VAR.test(node.target || '') || (CONTEXT_CODE_VAR.test(node.target || '') && fnMentions(fn, CODE_CONTEXT)))) {
              emitRandom(line, { detail: `${c} result bound to \`${node.target}\``, evidence: { binding: node.target } });
            }
            if (RANDOM_CALLS.has(c) && SECURITY_FN.test(fnBase) && node.kind !== 'assign') {
              emitRandom(line, { detail: `${c} feeds \`${fnBase}\``, evidence: { function: fnBase, source: c } });
            }
            // (a reading that only enters time arithmetic or a time comparison, `expiresAt = e + now`, `diffUTCTime exp now`, is an expiry
            // computation in a token-shaped function, not the token: Hasura's access-token refresh and its expiry sleeper)
            if (TIME_SOURCES.has(c) && SECURITY_FN.test(fnBase) && !clockOnlyInTimeArithmetic(fn, node, e, resolveFn)) emitRandom(line, { vuln: 'Clock value used as a security value', detail: `${c} feeds \`${fnBase}\``, evidence: { function: fnBase, source: c } });
            if (INPUT_READS.has(c) && !bounded && readsOutsideInput(fn, c, args, importsNetwork)) emit('hs-unbounded-input-read', file, line, { detail: `${c} reads everything`, confidence: 0.6 });
            // decompression of caller-supplied bytes with no bound on the input or the output: the caller sizes the allocation (a decompression bomb)
            if (DECOMPRESSORS.test(c) && args.length && mentionsRequest(args[args.length - 1]) && !bounded) emit('hs-unbounded-decompression', file, line, { detail: `${c} inflates caller-supplied bytes`, evidence: { decompressor: c } });
            // an allocation whose size is parsed caller text and is not clamped
            // (a number the framework parsed from the request, `n <- param "count" :: ActionM Int`, is parsed caller text too)
            if (ALLOCATORS.has(c) && args[0] && mentionsText(args[0]) && (mentionsRequest(args[0]) || callsIn(args[0]).some((x) => /(?:^|\.)(?:read|readMaybe|readEither)$/.test(x.callee))) && !callsIn(args[0]).some((x) => CLAMPS.test(x.callee)) && ![...names(args[0])].some((v) => sizeTestedVars.has(v))) {
              emit('hs-unbounded-allocation', file, line, { detail: `${c} sized by parsed caller text`, evidence: { allocator: c } });
            }
            // a partial function applied to caller text: one malformed value raises an uncaught exception
            // (a name the module DEFINES is that definition, not the library partial: yesod-core's where-bound `fromJust = error ..`, evaluated only
            // for its type under `typeOf`; the IR records such a call as resolved to a project function, or as a local function value)
            const shadowed = PARTIALS.has(c) && !!e.hs && (!!e.hs.target || e.hs.reason === 'local-function-value' || localBindings.has(c));
            if (PARTIALS.has(c) && !shadowed && !(NONEMPTY_TOTAL.test(c) && nonEmptyList(args[0])) && args.some((a) => mentionsText(a)) && !isTested(args, node.kind === 'assign' ? node.target : null, line)) emit('hs-partial-function-on-input', file, line, { detail: `${c} on caller-supplied input`, evidence: { partial: c }, inlineCtx: e.hs && e.hs.inlineCtx });
            // a session/token cookie assembled without HttpOnly or Secure
            if (c === 'Web.Cookie.defaultSetCookie') { /* handled on the record update below */ }
            // unbounded body
            if (BODY_CALLS.has(c) && !sizeChecked && !(c === 'Network.Wai.Conduit.sourceRequestBody' && bounded)) {
              const scottyLimit = /^Web\.Scotty/.test(c) ? scottyLimitFor(fn) : null;
              if (scottyLimit && scottyLimit.certain) {
                controls.push({ kind: 'scotty-body-limit', file: scottyLimit.fn.file, line: scottyLimit.fn.line, appliesTo: `${file}:${line}`, verified: true });
              } else if (scottyLimit) {
                controls.push({ kind: 'scotty-body-limit', file: scottyLimit.fn.file, line: scottyLimit.fn.line, appliesTo: `${file}:${line}`, verified: false });
                emit('hs-unbounded-request-body', file, line, { severity: 'low', confidence: 0.4, detail: c, uncertainty: [{ kind: 'unresolved-import', detail: `a scotty body limit is set (${scottyLimit.fn.file}:${scottyLimit.fn.line}); that this handler is registered in that application is not verified` }] });
              } else if (requestLimit) {
                controls.push({ kind: 'request-size-limit', file: requestLimit.file, line: requestLimit.line, appliesTo: `${file}:${line}`, verified: false });
                emit('hs-unbounded-request-body', file, line, { severity: 'low', confidence: 0.4, detail: c, uncertainty: [{ kind: 'unresolved-import', detail: `a request-size-limit middleware exists (${requestLimit.file}:${requestLimit.line}); that it wraps this handler is not verified` }] });
              } else emit('hs-unbounded-request-body', file, line, { detail: c });
            }
            // XML entity substitution (explicit opt-in only)
            if (c === 'Text.XML.HXT.Core.withSubstDTDEntities' && args[0]) {
              const a = args[0];
              const yes = (a.kind === 'ident' && /\.yes$/.test(a.name)) || (a.kind === 'literal' && /^true$/i.test(String(a.value)));
              if (yes) emit('hs-xml-entity-substitution', file, line, { detail: 'withSubstDTDEntities yes' });
            }
            // boundaries
            if (Object.hasOwn(UNSAFE_CALLS, c)) {
              const b = UNSAFE_CALLS[c];
              emit('hs-unsafe-io-boundary', file, line, { vuln: `Unsafe boundary: ${b}`, confidence: 0.5, modelNote: BOUNDARIES[b], detail: BOUNDARIES[b] });
            }
          }
        }

        // ── sensitive logging: forward propagation through assignments and conversions ──
        if (node.kind === 'assign' && node.source) {
          const src = node.source;
          const srcNames = names(src);
          let cls = null; let hashed = false;
          const seed = seeds(src);
          if (seed) cls = { name: seed, low: LOW_ENTROPY.test(seed) };
          for (const n of srcNames) if (sensitive.has(n)) { const s = sensitive.get(n); cls = { name: s.name, low: s.low }; hashed = hashed || s.hashed; }
          if (cls) {
            let cleared = false;
            // a yes/no answer about the credential (`accepted <- checkCredentials attempt`, a comparison, a conjunction) carries no credential text
            let root = src; for (let i = 0; i < 6 && root && root.kind === 'call' && typeof root.callee === 'string' && /(?:^|\.)(?:liftIO|pure|return|lift)$/.test(root.callee) && (root.args || []).length === 1; i++) root = root.args[0];
            if (root && ((root.kind === 'binary' && ['==', '/=', '!=', '&&', '||', '<', '>', '<=', '>='].includes(root.op)) || root.kind === 'logical')) cleared = true;
            // the binding says it holds a hash or digest (`hashedPassword <- hashPassword plain`): the stored form, whatever made it
            if (HASH_NAMED.test(node.target || '')) cleared = true;
            // the binding is later tested as a Bool (`if accepted`): it holds a yes/no answer about the credential, not its text
            if (condIdents.has(node.target)) cleared = true;
            if (root && root.kind === 'call' && typeof root.callee === 'string' && /(?:^|\.)(?:not|elem|notElem|null|isJust|isNothing|any|all|and|or)$/.test(root.callee)) cleared = true;
            // a project helper whose every return is such an answer (`checkCredentials a = pure (user a == "x" && password a == "y")`)
            if (root && root.kind === 'call' && typeof root.callee === 'string' && returnsYesNo(fir, root.callee)) cleared = true;
            for (const x of walk(src)) {
              if (x.kind !== 'call' || typeof x.callee !== 'string') continue;
              if (REDACTOR.test(x.callee)) cleared = true;
              if (STRONG_KDF.test(x.callee)) cleared = true;
              if (ANY_HASH_CALLS.has(x.callee) && !STRONG_KDF.test(x.callee)) { if (cls.low) hashed = true; else cleared = true; }
              if (x.callee === 'const') cleared = true;
            }
            if (!cleared) sensitive.set(node.target, { name: cls.name, low: cls.low, hashed, line: node.line });
            else sensitive.delete(node.target);
          } else if (sensitive.has(node.target)) sensitive.delete(node.target);
        }
        for (const root of exprs) {
          for (const e of walk(root)) {
            if (e.kind !== 'call' || typeof e.callee !== 'string') continue;
            const sink = HS_LOG_SINKS.find((s) => `${s.module}.${s.name}` === e.callee);
            if (!sink) continue;
            // a variadic log call (printf) interpolates every argument after the format into the message: each is judged on its own, so one
            // redacted value never clears a credential passed beside it
            const argList = sink.argFrom !== undefined ? (e.args || []).slice(sink.argFrom) : [(e.args || [])[sink.argIndex]];
            if (!argList.length || argList.every((a) => !a)) continue;
            // a file append is a log only when its path says so (a log, audit or trace file)
            if (sink.channel === 'file') { const p = (e.args || [])[0]; if (!(p && p.kind === 'literal' && /(?:log|audit|trace|journal)/i.test(String(p.value)))) continue; }
            // (a project function the IR inlined into the argument, `masked card`, keeps its origin in `hs.inlinedFrom`: a redactor by name earns the same credit inlined as called)
            const isRedacted = (a) => { for (const x of walk(a)) { if (x.kind === 'call' && typeof x.callee === 'string' && (REDACTOR.test(x.callee) || STRONG_KDF.test(x.callee) || x.callee === 'const')) return true; if (x.hs && typeof x.hs.inlinedFrom === 'string' && REDACTOR.test(x.hs.inlinedFrom.replace(/^.*::/, ''))) return true; } return false; };
            for (const arg of argList) {
              if (!arg) continue;
              let hit = null;
              // a labelled value: a literal that names a credential ("token=", "password: ") followed by a non-literal operand
              for (const x of walk(arg)) {
                if (x.kind === 'binary' && x.hs && x.hs.concat && x.left && x.left.kind === 'literal' && typeof x.left.value === 'string' && /^\s*[\w .-]*(?:pass(?:word|wd|phrase)?|pwd|secret|token|api_?key|authorization|bearer|private_?key|session_?id)[\w .-]*\s*[=:]\s*$/i.test(x.left.value) && x.right && x.right.kind !== 'literal') {
                  const lab = x.left.value.replace(/[=:\s]+$/, '').trim();
                  hit = { name: lab, low: LOW_ENTROPY.test(lab), hashed: false, var: lab };
                  break;
                }
              }
              for (const n of names(arg)) {
                if (hit) break;
                const bare = n.replace(/^\./, '');
                // a value built from a credential (`attempt = Attempt user password`) logged through a field that is not the credential
                // (`attemptUser attempt`, lowered to a member of `attempt`) is that field, not the secret
                if (sensitive.has(n) && !usedOnlyAsNonSensitiveField(arg, n)) hit = { ...sensitive.get(n), var: n };
                // a name that says it holds a hash or digest of the credential (`hashedPassword`, `tokenDigest`) is the stored form, not the secret
                else if (SENSITIVE.test(bare) && !pathBound.has(n) && !/^[A-Z][A-Za-z0-9_.]*\./.test(n) && !HASH_NAMED.test(bare)) hit = { name: bare, low: LOW_ENTROPY.test(bare), hashed: false, var: n };
                // the record itself, logged whole (`show attempt`), when one of its fields was built from a credential (`attempt.attemptPassword`)
                else if (!sensitive.has(n)) { const field = [...sensitive.keys()].find((k) => k.startsWith(`${n}.`)); if (field && !usedOnlyAsNonSensitiveField(arg, n)) hit = { ...sensitive.get(field), name: field, var: n }; }
                if (hit) break;
              }
              if (!hit) { const rec = wholeRecord(arg); if (rec) hit = { name: `${rec.type}.${rec.field}`, low: LOW_ENTROPY.test(rec.field), hashed: false, var: rec.name }; }
              if (hit && !isRedacted(arg)) {
                emit('hs-sensitive-logging', file, e.line || node.line, {
                  inlineCtx: e.hs && e.hs.inlineCtx,
                  severity: hit.hashed ? 'low' : 'high',
                  detail: hit.hashed ? `a fast hash of low-entropy \`${hit.name}\` reaches ${e.callee}` : `\`${hit.name}\` reaches ${e.callee}`,
                  evidence: { value: hit.name, via: hit.var, channel: sink.channel, hashed: hit.hashed },
                });
                break;
              }
            }
          }
        }
      }
      // A security-shaped function (`generateApiKey`, `newResetCode`) whose RESULT is built from a System.Random value: the generator was bound
      // to an ordinary name (`g <- newStdGen`, `let bytes = take 16 (randoms g)`), so neither the binding rule nor the "feeds the function" rule
      // above saw it; the value reaching the function's return is what makes it the token.
      // The bindings that hold a System.Random value (`g <- newStdGen`, `let bytes = take 16 (randoms g)`), followed through the function's own assignments.
      const hasRandom = (e) => { for (const x of walk(e)) if ((x.kind === 'call' && RANDOM_CALLS.has(x.callee)) || (x.kind === 'ident' && RANDOM_CALLS.has(x.name) && !(x.hs && x.hs.functionRef))) return true; return false; };
      const carriers = new Set(); let seedLine = null;
      for (let round = 0; round < 8; round++) {
        let grew = false;
        for (const n of fnNodes(fn)) if (n.kind === 'assign' && n.target && n.source && !carriers.has(n.target) && (hasRandom(n.source) || [...names(n.source)].some((x) => carriers.has(x)))) { carriers.add(n.target); if (seedLine === null || (Number.isFinite(n.line) && n.line < seedLine)) seedLine = n.line; grew = true; }
        if (!grew) break;
      }
      const carriesRandom = (e) => !!e && (hasRandom(e) || [...names(e)].some((x) => carriers.has(x)));
      // A security-shaped function (`generateApiKey`, `newResetCode`) whose RESULT is built from a System.Random value: the generator was bound
      // to an ordinary name, so neither the binding rule nor the "feeds the function" rule above saw it; the value reaching the function's
      // return is what makes it the token.
      if (!randomEmitted && SECURITY_FN.test(fnBase)) {
        const ret = fnReturns.find((n) => carriesRandom(n.value));
        if (ret) emitRandom(ret.line || seedLine || fn.line, { detail: `a System.Random value reaches the result of \`${fnBase}\``, evidence: { function: fnBase, via: [...carriers].slice(0, 4) } });
      }
      // By flow, whatever the names are: a System.Random value that becomes the VALUE of a cookie (a Set-Cookie header written by hand, a
      // header setter, scotty-cookie's `setSimpleCookie`, or web-cookie's `setCookieValue` field) is a session credential a client can predict.
      // The cookie's value is the sink; a random value in a cookie's other attributes (an expiry jitter) is not.
      if (!randomEmitted && (carriers.size || fnNodes(fn).some((n) => [n.value, n.source, ...(n.args || [])].some((ex) => ex && hasRandom(ex))))) {
        for (const n of fnNodes(fn)) {
          if (randomEmitted) break;
          const roots = [];
          if (n.kind === 'assign' && n.source) roots.push(n.source);
          if (n.kind === 'return' && n.value) roots.push(n.value);
          if (n.kind === 'call') roots.push({ kind: 'call', callee: n.callee, args: n.args || [], line: n.line });
          for (const root of roots) {
            for (const e of walk(root)) {
              if (randomEmitted) break;
              let valueExpr = null; let sink = null;
              if (e.kind === 'call' && typeof e.callee === 'string' && /(?:^|\.)setSimpleCookie$/.test(e.callee) && (e.args || []).length >= 2) { valueExpr = e.args[1]; sink = 'setSimpleCookie'; }
              else if (e.kind === 'object' && e.hs && e.hs.update && Array.isArray(e.props)) { const p = e.props.find((x) => x && x.key === 'setCookieValue'); if (p) { valueExpr = p.value; sink = 'setCookieValue'; } }
              else if (e.kind === 'call' && typeof e.callee === 'string' && /(?:^|\.)(?:setHeader|addHeader|setResponseHeader|modifyHeader)$/.test(e.callee) && (e.args || []).length >= 2) {
                const k = e.args[0];
                if (k && ((k.kind === 'literal' && /^set-cookie$/i.test(String(k.value))) || (k.kind === 'ident' && SET_COOKIE_HEADER.has(k.name)))) { valueExpr = e.args[1]; sink = 'Set-Cookie header'; }
              } else if (e.kind === 'array' && e.hs && e.hs.tuple && e.elements.length === 2) {
                const k = e.elements[0];
                if (k && ((k.kind === 'ident' && SET_COOKIE_HEADER.has(k.name)) || (k.kind === 'literal' && /^set-cookie$/i.test(String(k.value))))) { valueExpr = e.elements[1]; sink = 'Set-Cookie header'; }
              }
              if (valueExpr && carriesRandom(valueExpr)) emitRandom(e.line || n.line, { detail: `a System.Random value becomes the value of a cookie (${sink})`, evidence: { function: fnBase, sink, via: [...carriers].slice(0, 4) } });
            }
          }
        }
      }
    }
  } catch (err) { holes.push({ kind: 'module', file, family: 'hs-security-rules', failure: describeFailure(err, { stage: 'hs-security-rules', file }) }); currentFn = null; } }

  // de-duplicate (a call visited through both a node and its parent expression)
  const seen = new Set();
  const out = [];
  for (const f of findings) { if (seen.has(f.id)) continue; seen.add(f.id); out.push(f); }
  void notes; void opts;
  // A call-site copy of a finding the helper itself reports (the helper's body was inlined at the call) is dropped; a call-site finding
  // whose helper reports nothing (the password shape is visible only at the call) is kept.
  // The kept finding lists the call sites it also covers (`alsoAt`), so a reviewer still sees every line of the one weakness.
  const byKey = new Map(out.map((f) => [`${f.rule}|${f.file}|${f._fnQid}`, f]));
  const deduped = out.filter((f) => {
    const helper = f.inlineCtx && f._fnQid !== f.inlineCtx ? byKey.get(`${f.rule}|${f.file}|${f.inlineCtx}`) : null;
    if (!helper) return true;
    helper.alsoAt = [...(helper.alsoAt || []), { line: f.line, reason: 'the same helper inlined at this call' }];
    return false;
  });
  for (const f of deduped) delete f._fnQid;
  return { findings: deduped, controls, notes, holes };
}
