// Haskell library/API model registry (HS-003, shared by HS-004..HS-006).
//
// One declarative table of the library surfaces the Haskell analysers understand: where untrusted
// data comes from, which calls are dangerous in which CWE family, and which calls legitimately
// neutralise which family. The taint catalog (`dataflow/catalog-haskell.js`) is GENERATED from this
// table, so there is no second list to drift.
//
// Identity, not names. Every entry is keyed by the defining MODULE plus the function name
// (`System.Process.callCommand`). The Haskell IR resolves a call through the file's imports to the
// qualified name before the catalog sees it, so a user's own `execute` becomes `Main.execute` and
// never matches `Database.PostgreSQL.Simple.execute`. A wildcard import that the registry itself
// proves is the only provider of a name is resolved through `qualifyAmbiguous` and recorded as
// uncertain, never silently trusted.
//
// Version honesty. `tested` lists the package versions the model was written against (the exact
// library versions in each model fixture). A model applies to every version of the package unless
// `since`/`until` narrow it; an unrecognised version is reported by `modelStatus`, not assumed safe.
//
// Not modelled on purpose: type correctness, `Text`/`ByteString`/`newtype` wrappers, JSON decoding
// and `Safe Haskell` never sanitize (nothing here treats them as a sanitizer), and nothing here
// claims a vulnerability class for an API whose behaviour is not described.

export const HS_MODEL_VERSION = 'haskell-models/1';

const E = (module, names) => names.map((name) => ({ module, name }));
const q = (module, name) => `${module}.${name}`;

// ── packages ────────────────────────────────────────────────────────────────
export const HS_PACKAGES = Object.freeze({
  base: { modules: ['Prelude', 'System.IO', 'System.Environment', 'System.Exit', 'Data.List', 'Data.Char', 'Data.Maybe', 'Control.Monad'], tested: ['4.18', '4.19'] },
  process: { modules: ['System.Process', 'System.Process.Typed'], tested: ['1.6.17', '1.6.18'] },
  directory: { modules: ['System.Directory'], tested: ['1.3.8'] },
  filepath: { modules: ['System.FilePath', 'System.FilePath.Posix'], tested: ['1.4.100'] },
  'postgresql-simple': { modules: ['Database.PostgreSQL.Simple', 'Database.PostgreSQL.Simple.Types', 'Database.PostgreSQL.Simple.ToField'], tested: ['0.6.5', '0.7.0'] },
  'mysql-simple': { modules: ['Database.MySQL.Simple'], tested: ['0.4.9'] },
  'sqlite-simple': { modules: ['Database.SQLite.Simple'], tested: ['0.4.18'] },
  persistent: { modules: ['Database.Persist.Sql'], tested: ['2.14'] },
  scotty: { modules: ['Web.Scotty', 'Web.Scotty.Trans'], tested: ['0.12', '0.20'] },
  wai: { modules: ['Network.Wai'], tested: ['3.2'] },
  yesod: { modules: ['Yesod.Core', 'Yesod'], tested: ['1.6'] },
  'http-client': { modules: ['Network.HTTP.Client', 'Network.HTTP.Client.TLS'], tested: ['0.7'] },
  'http-conduit': { modules: ['Network.HTTP.Simple', 'Network.HTTP.Conduit'], tested: ['2.3'] },
  wreq: { modules: ['Network.Wreq', 'Network.Wreq.Session'], tested: ['0.5'] },
  'blaze-html': { modules: ['Text.Blaze', 'Text.Blaze.Html', 'Text.Blaze.Html5', 'Text.Blaze.Internal'], tested: ['0.9'] },
  'blaze-builder': { modules: ['Blaze.ByteString.Builder.Html.Utf8', 'Blaze.ByteString.Builder.Html.Word'], tested: ['0.4.4'] },
  'typed-process': { modules: ['System.Process.Typed'], tested: ['0.2.13'] },
  esqueleto: { modules: ['Database.Esqueleto', 'Database.Esqueleto.Experimental', 'Database.Esqueleto.Legacy'], tested: ['3.6'] },
  'optparse-applicative': { modules: ['Options.Applicative'], tested: ['0.19'] },
  lucid: { modules: ['Lucid', 'Lucid.Base'], tested: ['2.11'] },
  shakespeare: { modules: ['Text.Hamlet', 'Text.Shakespeare'], tested: ['2.0'] },
  text: { modules: ['Data.Text', 'Data.Text.IO', 'Data.Text.Lazy', 'Data.Text.Lazy.IO', 'Data.Text.Encoding'], tested: ['2.0'] },
  cryptonite: { modules: ['Crypto.Hash', 'Crypto.Cipher.Types', 'Crypto.Random', 'Crypto.KDF.PBKDF2', 'Crypto.Hash.MD5', 'Crypto.Hash.SHA1', 'Crypto.Hash.SHA256', 'Crypto.Hash.SHA512', 'Crypto.Cipher.ChaChaPoly1305'], tested: ['0.30'] },
  random: { modules: ['System.Random'], tested: ['1.2'] },
  hxt: { modules: ['Text.XML.HXT.Core'], tested: ['9.3'] },
  bytestring: { modules: ['Data.ByteString', 'Data.ByteString.Char8', 'Data.ByteString.Lazy'], tested: ['0.11', '0.12'] },
  // Written from each library's documented API and checked only against the development cases in test/haskell/haskell-models-extended.test.js, which are
  // plain source scans: no GHC build against these packages was run, so `tested` is empty and `modelStatus` reports every version as untested.
  process_legacy: { modules: ['System.Cmd'], tested: [] },
  turtle: { modules: ['Turtle'], tested: [] },
  shelly: { modules: ['Shelly', 'Shelly.Lifted'], tested: [] },
  hasql: { modules: ['Hasql.Session', 'Hasql.Statement'], tested: [] },
  hint: { modules: ['Language.Haskell.Interpreter'], tested: [] },
  HDBC: { modules: ['Database.HDBC'], tested: [] },
  'direct-sqlite': { modules: ['Database.SQLite3'], tested: [] },
  'postgresql-libpq': { modules: ['Database.PostgreSQL.LibPQ'], tested: [] },
  'persistent-backends': { modules: ['Database.Persist.Postgresql', 'Database.Persist.Sqlite', 'Database.Persist.MySQL', 'Database.Persist'], tested: [] },
  req: { modules: ['Network.HTTP.Req'], tested: [] },
  HTTP: { modules: ['Network.HTTP'], tested: [] },
  snap: { modules: ['Snap.Core', 'Snap'], tested: [] },
  websockets: { modules: ['Network.WebSockets'], tested: [] },
  zlib: { modules: ['Codec.Compression.GZip', 'Codec.Compression.Zlib'], tested: [] },
  bzlib: { modules: ['Codec.Compression.BZip'], tested: [] },
  lzma: { modules: ['Codec.Compression.Lzma'], tested: [] },
  amqp: { modules: ['Network.AMQP'], tested: [] },
  Spock: { modules: ['Web.Spock', 'Web.Spock.Core'], tested: [] },
  happstack: { modules: ['Happstack.Server', 'Happstack.Server.Internal.Types'], tested: [] },
  network: { modules: ['Network.Socket.ByteString', 'Network.Socket.ByteString.Lazy'], tested: [] },
  unix: { modules: ['System.Posix.Files'], tested: [] },
  jwt: { modules: ['Web.JWT'], tested: [] },
  'servant-auth-server': { modules: ['Servant.Auth.Server'], tested: [] },
  'clientsession': { modules: ['Web.ClientSession'], tested: [] },
  connection: { modules: ['Network.Connection'], tested: [] },
  HsOpenSSL: { modules: ['OpenSSL.Session'], tested: [] },
  'wai-extra': { modules: ['Network.Wai.Parse', 'Network.Wai.Conduit'], tested: [] },
  'scotty-cookie': { modules: ['Web.Scotty.Cookie'], tested: [] },
  ihp: { modules: ['IHP.ControllerPrelude', 'IHP.Controller.Param'], tested: [] },
  'http-types': { modules: ['Network.HTTP.Types', 'Network.HTTP.Types.Header'], tested: [] },
  'conduit-extra': { modules: ['Data.Conduit.Binary', 'Data.Conduit.Combinators'], tested: [] },
  'uri-parsing': { modules: ['Text.URI'], tested: [] },
  'snap-fileserve': { modules: ['Snap.Util.FileServe'], tested: [] },
});

// ── sources ─────────────────────────────────────────────────────────────────
// provenance follows the existing taxonomy: http-body | url-param | path-param | header | cookie | env | cli | file-read | stdin | network
const SRC = [];
const src = (module, names, provenance, label, extra = {}) => { for (const e of E(module, names)) SRC.push({ ...e, provenance, label: `${label}${names.length > 1 ? '' : ''}`, package: extra.package, framework: extra.framework || null }); };
/** The label of wai-extra's `fileContent` source, read by `haskell-trust.js` (a path operation on it reads the framework's temporary file). */
export const UPLOAD_CONTENT_LABEL = 'uploaded file content';

src('Prelude', ['getLine', 'getContents', 'readLn', 'interact'], 'stdin', 'standard input', { package: 'base' });
// `getLine` and `getContents` read standard input. `hGetLine`/`hGetContents`/`hGetChar` read WHATEVER handle they are given (a file the program opened,
// a child process's pipe, a socket, or stdin), so they are modelled as a read through a handle, not as standard input.
src('System.IO', ['getLine', 'getContents'], 'stdin', 'handle input', { package: 'base' });
src('System.IO', ['hGetLine', 'hGetContents', 'hGetChar'], 'file-read', 'handle input', { package: 'base' });
src('Data.Text.IO', ['getLine', 'getContents', 'interact'], 'stdin', 'text input', { package: 'text' });
src('Data.Text.IO', ['hGetLine', 'hGetContents'], 'file-read', 'text input', { package: 'text' });
src('Data.ByteString', ['getLine', 'getContents'], 'stdin', 'bytes input', { package: 'bytestring' });
src('Data.ByteString', ['hGetLine', 'hGetContents'], 'file-read', 'bytes input', { package: 'bytestring' });
src('Data.ByteString.Char8', ['getLine', 'getContents'], 'stdin', 'bytes input', { package: 'bytestring' });
src('Data.ByteString.Char8', ['hGetLine', 'hGetContents'], 'file-read', 'bytes input', { package: 'bytestring' });
src('System.Environment', ['getArgs'], 'cli', 'command-line argument', { package: 'base' });
// optparse-applicative (0.19.0.0): the parsed options record is the command line (`opts <- execParser parserInfo`; each field is an argument).
src('Options.Applicative', ['execParser', 'customExecParser'], 'cli', 'command-line options (optparse-applicative)', { package: 'optparse-applicative' });
src('System.Environment', ['getEnv', 'lookupEnv', 'getEnvironment'], 'env', 'environment variable', { package: 'base' });
src('Prelude', ['readFile'], 'file-read', 'file content', { package: 'base' });
src('System.IO', ['readFile'], 'file-read', 'file content', { package: 'base' });
src('Data.Text.IO', ['readFile'], 'file-read', 'file content', { package: 'text' });
src('Data.ByteString', ['readFile'], 'file-read', 'file content', { package: 'bytestring' });
src('Data.ByteString.Lazy', ['readFile'], 'file-read', 'file content', { package: 'bytestring' });
// HTTP: scotty
src('Web.Scotty', ['param', 'params', 'queryParam', 'queryParams', 'captureParam', 'captureParams', 'formParam', 'formParams', 'pathParam'], 'url-param', 'scotty request parameter', { package: 'scotty', framework: 'scotty' });
src('Web.Scotty', ['header', 'headers'], 'header', 'scotty request header', { package: 'scotty', framework: 'scotty' });
src('Web.Scotty', ['body', 'jsonData', 'files', 'filesOpts'], 'http-body', 'scotty request body', { package: 'scotty', framework: 'scotty' });
src('Web.Scotty.Trans', ['param', 'params', 'queryParam', 'queryParams', 'captureParam', 'captureParams', 'formParam', 'formParams', 'pathParam'], 'url-param', 'scotty request parameter', { package: 'scotty', framework: 'scotty' });
src('Web.Scotty.Trans', ['header', 'headers'], 'header', 'scotty request header', { package: 'scotty', framework: 'scotty' });
src('Web.Scotty.Trans', ['body', 'jsonData', 'files', 'filesOpts'], 'http-body', 'scotty request body', { package: 'scotty', framework: 'scotty' });
// HTTP: WAI
src('Network.Wai', ['queryString', 'rawQueryString', 'rawPathInfo', 'pathInfo'], 'url-param', 'WAI request target', { package: 'wai', framework: 'wai' });
src('Network.Wai', ['requestHeaders', 'requestHeaderHost', 'requestHeaderReferer', 'requestHeaderUserAgent'], 'header', 'WAI request header', { package: 'wai', framework: 'wai' });
src('Network.Wai', ['getRequestBodyChunk', 'strictRequestBody', 'lazyRequestBody', 'requestBody'], 'http-body', 'WAI request body', { package: 'wai', framework: 'wai' });
// HTTP: yesod
src('Yesod.Core', ['lookupGetParam', 'lookupGetParams', 'lookupPostParam', 'lookupPostParams', 'runInputGet', 'runInputPost', 'lookupHeader', 'lookupCookie', 'lookupBearerAuth'], 'url-param', 'yesod request input', { package: 'yesod', framework: 'yesod' });
src('Yesod', ['lookupGetParam', 'lookupGetParams', 'lookupPostParam', 'lookupPostParams', 'runInputGet', 'runInputPost', 'lookupHeader', 'lookupCookie', 'lookupBearerAuth'], 'url-param', 'yesod request input', { package: 'yesod', framework: 'yesod' });
// HTTP responses are untrusted data too when they come back from a remote service the app calls
src('Network.HTTP.Simple', ['getResponseBody'], 'network', 'remote HTTP response', { package: 'http-conduit' });
src('Network.HTTP.Client', ['responseBody'], 'network', 'remote HTTP response', { package: 'http-client' });
// More file readers, and more web frameworks. Each reads a value the client (or the file's author) controls.
src('Data.ByteString.Char8', ['readFile'], 'file-read', 'file content', { package: 'bytestring' });
src('Data.ByteString.Lazy.Char8', ['readFile'], 'file-read', 'file content', { package: 'bytestring' });
src('Data.Text.Lazy.IO', ['readFile'], 'file-read', 'file content', { package: 'text' });
src('Network.Socket.ByteString', ['recv', 'recvFrom'], 'network', 'bytes read from a socket', { package: 'network' });
src('Network.Socket.ByteString.Lazy', ['recv', 'getContents'], 'network', 'bytes read from a socket', { package: 'network' });
src('Network.HTTP', ['getResponseBody'], 'network', 'remote HTTP response', { package: 'HTTP' });
// Snap
src('Snap.Core', ['getParam', 'getPostParam', 'getQueryParam', 'getParams', 'getPostParams', 'getQueryParams'], 'url-param', 'snap request parameter', { package: 'snap', framework: 'snap' });
src('Snap.Core', ['readRequestBody', 'getRequestBody'], 'http-body', 'snap request body', { package: 'snap', framework: 'snap' });
src('Snap', ['getParam', 'getPostParam', 'getQueryParam', 'getParams', 'getPostParams', 'getQueryParams'], 'url-param', 'snap request parameter', { package: 'snap', framework: 'snap' });
// Snap's request record and cookies: a header read from the Request (`getHeader "X-Repo-Url" req`), the request line's pieces, a cookie's value.
src('Snap.Core', ['getHeader', 'rqHeaders', 'getsRequest'], 'header', 'snap request header', { package: 'snap', framework: 'snap' });
src('Snap.Core', ['rqURI', 'rqPathInfo', 'rqQueryString', 'rqContextPath'], 'url-param', 'snap request line', { package: 'snap', framework: 'snap' });
src('Snap.Core', ['getCookie', 'rqCookies', 'cookieValue'], 'cookie', 'snap request cookie', { package: 'snap', framework: 'snap' });
src('Snap', ['getHeader', 'rqHeaders', 'getsRequest'], 'header', 'snap request header', { package: 'snap', framework: 'snap' });
src('Snap', ['getCookie', 'rqCookies', 'cookieValue'], 'cookie', 'snap request cookie', { package: 'snap', framework: 'snap' });
// A websocket message is the remote client's bytes; a message-queue payload is whatever a producer put on the queue.
src('Network.WebSockets', ['receiveData', 'receiveDataMessage', 'receive', 'fromDataMessage'], 'network', 'websocket message', { package: 'websockets' });
src('Network.AMQP', ['msgBody'], 'network', 'message-queue payload', { package: 'amqp' });
// Spock
src('Web.Spock', ['param', "param'", 'params'], 'url-param', 'spock request parameter', { package: 'Spock', framework: 'spock' });
// `get ("invoices" <//> var <//> "pdf") $ \number -> ..`: the handler lambda's parameters are the route's captures. `var` is a path piece, not a
// value; `haskell-ir.js` (`ROUTE_CAPTURES`) seeds each parameter of a route handler lambda with a call of this name so the source machinery labels it.
src('Web.Spock', ['var'], 'url-param', 'spock route capture', { package: 'Spock', framework: 'spock' });
src('Web.Spock', ['header', 'cookie', 'cookies'], 'header', 'spock request header or cookie', { package: 'Spock', framework: 'spock' });
src('Web.Spock', ['body', 'jsonBody', "jsonBody'", 'files'], 'http-body', 'spock request body', { package: 'Spock', framework: 'spock' });
src('Web.Spock.Core', ['param', "param'", 'params'], 'url-param', 'spock request parameter', { package: 'Spock', framework: 'spock' });
// Happstack
src('Happstack.Server', ['look', 'lookText', "lookText'", 'lookBS', 'lookRead', 'lookPairs', 'lookPairsBS', 'lookCookieValue'], 'url-param', 'happstack request input', { package: 'happstack', framework: 'happstack' });
// Yesod: the whole request value and its body
src('Yesod.Core', ['getRequest', 'rawRequestBody', 'runRequestBody', 'lookupFile', 'lookupFiles'], 'http-body', 'yesod request', { package: 'yesod', framework: 'yesod' });
src('Yesod', ['getRequest', 'rawRequestBody', 'runRequestBody', 'lookupFile', 'lookupFiles'], 'http-body', 'yesod request', { package: 'yesod', framework: 'yesod' });
// Scotty: the underlying WAI request
src('Web.Scotty', ['request'], 'http-body', 'scotty WAI request', { package: 'scotty', framework: 'scotty' });
src('Web.Scotty.Trans', ['request'], 'http-body', 'scotty WAI request', { package: 'scotty', framework: 'scotty' });
// The request accessors a handler really uses, beyond the first few: the Maybe/Either forms of the same parameter reads (scotty 0.20+),
// the raw body reader, cookies, and the JSON body helpers of yesod. Each reads a value the client controls.
for (const mod of ['Web.Scotty', 'Web.Scotty.Trans']) {
  src(mod, ['queryParamMaybe', 'pathParamMaybe', 'formParamMaybe', 'queryParamEither', 'formParamEither', 'paramsEither'], 'url-param', 'scotty request parameter', { package: 'scotty', framework: 'scotty' });
  src(mod, ['bodyReader', 'bodyRaw'], 'http-body', 'scotty request body', { package: 'scotty', framework: 'scotty' });
}
src('Web.Scotty.Cookie', ['getCookie', 'getCookies'], 'cookie', 'scotty request cookie', { package: 'scotty-cookie', framework: 'scotty' });
// IHP: a controller action reads the request with `param @Text "name"` (a pure function over the implicit request): the value is whatever the client sent.
for (const mod of ['IHP.ControllerPrelude', 'IHP.Controller.Param']) {
  src(mod, ['param', 'paramText', 'paramOrNothing', 'paramOrDefault', 'paramList'], 'url-param', 'IHP request parameter', { package: 'ihp', framework: 'ihp' });
}
for (const mod of ['Yesod.Core', 'Yesod']) {
  src(mod, ['parseJsonBody', 'requireJsonBody', 'parseCheckJsonBody', 'requireCheckJsonBody', 'lookupCookies', 'lookupHeaders'], 'http-body', 'yesod request body', { package: 'yesod', framework: 'yesod' });
  src(mod, ['lookupBasicAuth'], 'header', 'yesod request header', { package: 'yesod', framework: 'yesod' });
}
src('Yesod.Core.Json', ['parseJsonBody', 'requireJsonBody', 'parseCheckJsonBody', 'requireCheckJsonBody'], 'http-body', 'yesod request body', { package: 'yesod', framework: 'yesod' });
// WAI: the multipart/form body parsers and the conduit request body, and the request's host and cookie headers
src('Network.Wai.Parse', ['parseRequestBody', 'parseRequestBodyEx'], 'http-body', 'WAI parsed request body', { package: 'wai-extra', framework: 'wai' });
// the name and content type of an uploaded file are fields the client wrote into the multipart body (`fileName fi` is the browser's file name, verbatim)
src('Network.Wai.Parse', ['fileName', 'fileContentType'], 'upload', 'uploaded file field', { package: 'wai-extra', framework: 'wai' });
// `fileContent` is the client's bytes under `lbsBackEnd` and, under `tempFileBackEnd`, the PATH of the temporary file the framework wrote them
// to. Only the second type-checks as a FilePath, so a path operation on `fileContent` always reads the framework's own file: `haskell-trust.js`
// lowers such a CWE-22 finding (`framework-controlled`); every other use of the content stays request input. The label is what tells them apart.
src('Network.Wai.Parse', ['fileContent'], 'upload', UPLOAD_CONTENT_LABEL, { package: 'wai-extra', framework: 'wai' });
src('Network.Wai.Conduit', ['sourceRequestBody'], 'http-body', 'WAI request body stream', { package: 'wai-extra', framework: 'wai' });

// A text parameter of an exported function that returns a web-framework HANDLER value (a Scotty action, a Yesod handler or widget, a Servant handler,
// a WAI application) receives what the framework took from the request: a route piece, a query value, a body field. That is a request source, so it
// is labelled as one. Every other exported function's text parameter stays the weaker `hs:caller-controlled` source (the caller of a library
// function is not known to be a client). The module must import the framework AND the function's declared result must be its handler type; a
// helper in a framework module that returns plain text is not a handler.
export const HS_HANDLER_PARAM_SOURCES = Object.freeze({
  scotty: { decorator: 'hs:handler-param:scotty', framework: 'scotty', modules: ['Web.Scotty', 'Web.Scotty.Trans'], result: /\b(?:ActionM|ActionT)\b/, provenance: 'url-param', label: 'route, query or body value handed to a Scotty action (request input)' },
  // Yesod's routes DSL dispatches to functions named by convention (`getFooR`, `postFooR`, `handleFooR`; the same rule `haskell-web.js` uses to
  // list routes), and those are the functions whose parameters are route pieces. Any other function returning a handler or widget value is a helper
  // whose text parameters its CALLER fills (yesod's own `addStaticContentExternal minify hash staticDir toRoute ext'`), so `handlerName` keeps them at
  // the weaker caller-controlled label; the result type still makes the function an entry handler for reachability.
  yesod: { decorator: 'hs:handler-param:yesod', framework: 'yesod', modules: ['Yesod', 'Yesod.Core', 'Yesod.Auth'], result: /\b(?:Handler|HandlerFor|HandlerT|Widget|WidgetFor|WidgetT)\b/, handlerName: /^(?:get|post|put|delete|patch|options|head|handle)[A-Z][A-Za-z0-9_']*R$/, provenance: 'url-param', label: 'route piece or request value handed to a Yesod handler (request input)' },
  servant: { decorator: 'hs:handler-param:servant', framework: 'servant', modules: ['Servant', 'Servant.API', 'Servant.Server', 'Servant.Auth', 'Servant.Auth.Server'], result: /\b(?:Handler|ServerT|AppM)\b/, provenance: 'url-param', label: 'capture, query or body value handed to a Servant handler (request input)' },
  // WAI hands an application only the Request (and the respond continuation): a text parameter of a function returning `IO ResponseReceived`,
  // `Application` or `Middleware` is whatever its CALLER passed (IHP's `renderFile filePath contentType`, called with the application's own
  // paths), never a request value. The result type still makes the function an entry handler for reachability (`entryHandlerOf`); `params:
  // false` keeps its text parameters at the weaker caller-controlled label. Request data reaches a WAI handler through the Request accessors.
  wai: { decorator: 'hs:handler-param:wai', framework: 'wai', modules: ['Network.Wai', 'Network.Wai.Handler.Warp'], result: /\b(?:ResponseReceived|Application|Middleware)\b/, provenance: 'url-param', label: 'request value handed to a WAI application (request input)', params: false },
});
/** What a parameter-annotation source says about itself: the label an evidence chain shows and, for a request value, its provenance. */
export function paramSourceInfo(decorator) {
  for (const d of Object.values(HS_HANDLER_PARAM_SOURCES)) if (d.decorator === decorator) return { label: d.label, provenance: d.provenance };
  if (decorator === 'hs:caller-controlled') return { label: 'text parameter of an exported function (caller-controlled)', provenance: null };
  return null;
}
/** The framework whose handler type a function with this signature returns, among the frameworks the module imports; null for a plain library function. */
export function handlerFrameworkOf(importedModules, resultText) {
  if (!resultText) return null;
  const mods = new Set(importedModules || []);
  for (const def of Object.values(HS_HANDLER_PARAM_SOURCES)) {
    if (def.modules.some((m) => mods.has(m)) && def.result.test(resultText)) return def;
  }
  return null;
}

// ── sinks ───────────────────────────────────────────────────────────────────
// family: the taint family the existing engine already uses (cmd | sql | path | url | xss)
const SINK = [];
const sink = (module, names, def) => { for (const e of E(module, names)) SINK.push({ ...e, ...def }); };

// CWE-78. A shell string is parsed by /bin/sh; an executable path is not, but a tainted one is still arbitrary execution.
sink('System.Process', ['callCommand', 'system', 'rawSystem'], { family: 'cmd', cwe: 'CWE-78', severity: 'critical', argIndex: 0, shell: true, package: 'process', vuln: 'OS Command Injection (shell string)', remediation: 'Do not build a shell string from input. Use `callProcess "prog" [args]` (no shell) with a fixed program, and validate each argument.' });
sink('System.Process', ['shell'], { family: 'cmd', cwe: 'CWE-78', severity: 'critical', argIndex: 0, shell: true, package: 'process', vuln: 'OS Command Injection (shell command spec)', remediation: 'Use `proc` with a fixed program and an argument list instead of `shell`.' });
sink('System.Process', ['spawnCommand', 'readCreateProcess'], { family: 'cmd', cwe: 'CWE-78', severity: 'critical', argIndex: 0, shell: true, package: 'process', vuln: 'OS Command Injection (spawnCommand)', remediation: 'Use `spawnProcess "prog" [args]` with a fixed program.' });
sink('System.Process', ['callProcess', 'spawnProcess', 'readProcess', 'readProcessWithExitCode', 'proc', 'createProcess'], { family: 'cmd', cwe: 'CWE-78', severity: 'high', argIndex: 0, shell: false, package: 'process', vuln: 'OS Command Injection (attacker-chosen executable)', remediation: 'The program path must be a fixed value or chosen from an allow-list.' });
// Argument/option injection: shell-free, so no shell parsing, but an attacker still steers the program (`--output=/etc/x`, `-e`).
sink('System.Process', ['callProcess', 'spawnProcess', 'proc'], { family: 'cmd', cwe: 'CWE-88', severity: 'medium', argIndex: 1, shell: false, argv: true, package: 'process', vuln: 'Argument Injection (process arguments)', remediation: 'Shell-free argument lists prevent shell parsing but not option injection: validate each argument against an allow-list and insert `--` before untrusted values.' });
sink('System.Process', ['readProcess', 'readProcessWithExitCode'], { family: 'cmd', cwe: 'CWE-88', severity: 'medium', argIndex: 1, shell: false, argv: true, package: 'process', vuln: 'Argument Injection (process arguments)', remediation: 'Validate each argument against an allow-list and insert `--` before untrusted values.' });
sink('System.Process.Typed', ['shell'], { family: 'cmd', cwe: 'CWE-78', severity: 'critical', argIndex: 0, shell: true, package: 'process', vuln: 'OS Command Injection (typed-process shell)', remediation: 'Use `proc` with a fixed program and an argument list.' });
// typed-process (names read from the 0.2.13.0 Haddock index): `proc prog args` builds the ProcessConfig that `readProcess`, `runProcess`,
// `startProcess` and `withProcess*` run, so the construction is the sink: the program (CWE-78) and the argument list (CWE-88), as for process.
sink('System.Process.Typed', ['proc'], { family: 'cmd', cwe: 'CWE-78', severity: 'high', argIndex: 0, shell: false, package: 'typed-process', vuln: 'OS Command Injection (attacker-chosen executable)', remediation: 'The program path must be a fixed value or chosen from an allow-list.' });
sink('System.Process.Typed', ['proc'], { family: 'cmd', cwe: 'CWE-88', severity: 'medium', argIndex: 1, shell: false, argv: true, package: 'typed-process', vuln: 'Argument Injection (process arguments)', remediation: 'Shell-free argument lists prevent shell parsing but not option injection: validate each argument against an allow-list and insert `--` before untrusted values.' });

// CWE-22. Path-taking operations.
const PATH_FN = ['readFile', 'writeFile', 'appendFile', 'openFile', 'withFile', 'readFile\'', 'openBinaryFile', 'withBinaryFile'];
sink('Prelude', ['readFile', 'writeFile', 'appendFile'], { family: 'path', cwe: 'CWE-22', severity: 'high', argIndex: 0, package: 'base', vuln: 'Path Traversal', remediation: 'Resolve the path with `canonicalizePath` and confirm it stays under an allowed base directory, or accept only a bare file name (`takeFileName p == p`).' });
sink('System.IO', ['openFile', 'withFile', 'openBinaryFile', 'withBinaryFile', 'readFile', 'writeFile', 'appendFile'], { family: 'path', cwe: 'CWE-22', severity: 'high', argIndex: 0, package: 'base', vuln: 'Path Traversal', remediation: 'Resolve the path with `canonicalizePath` and confirm it stays under an allowed base directory.' });
sink('Data.Text.IO', ['readFile', 'writeFile', 'appendFile'], { family: 'path', cwe: 'CWE-22', severity: 'high', argIndex: 0, package: 'text', vuln: 'Path Traversal', remediation: 'Confirm the canonical path stays under an allowed base directory.' });
sink('Data.ByteString', ['readFile', 'writeFile', 'appendFile'], { family: 'path', cwe: 'CWE-22', severity: 'high', argIndex: 0, package: 'bytestring', vuln: 'Path Traversal', remediation: 'Confirm the canonical path stays under an allowed base directory.' });
sink('Data.ByteString.Lazy', ['readFile', 'writeFile', 'appendFile'], { family: 'path', cwe: 'CWE-22', severity: 'high', argIndex: 0, package: 'bytestring', vuln: 'Path Traversal', remediation: 'Confirm the canonical path stays under an allowed base directory.' });
sink('System.Directory', ['removeFile', 'removeDirectory', 'removeDirectoryRecursive', 'removePathForcibly', 'createDirectory', 'createDirectoryIfMissing', 'listDirectory', 'getDirectoryContents', 'doesFileExist', 'doesDirectoryExist', 'getPermissions', 'setPermissions', 'setCurrentDirectory', 'withCurrentDirectory', 'getFileSize'], { family: 'path', cwe: 'CWE-22', severity: 'high', argIndex: 0, package: 'directory', vuln: 'Path Traversal (filesystem operation)', remediation: 'Confirm the canonical path stays under an allowed base directory before using it.' });
sink('System.Directory', ['copyFile', 'renameFile', 'renamePath', 'renameDirectory', 'copyFileWithMetadata'], { family: 'path', cwe: 'CWE-22', severity: 'high', argIndex: 'all', package: 'directory', vuln: 'Path Traversal (copy/rename)', remediation: 'Confirm both canonical paths stay under an allowed base directory.' });
void PATH_FN;

// CWE-89. The query TEXT is the sink; parameters bound through `Only`/`(a, b)` are the safe form.
const SQL = { family: 'sql', cwe: 'CWE-89', severity: 'critical', argIndex: 1, vuln: 'SQL Injection (query text)', remediation: 'Pass values as parameters: `query conn "SELECT … WHERE id = ?" (Only x)`. Never concatenate input into the query text.' };
sink('Database.PostgreSQL.Simple', ['query', 'execute', 'executeMany', 'returning', 'fold', 'forEach'], { ...SQL, package: 'postgresql-simple' });
sink('Database.PostgreSQL.Simple', ['query_', 'execute_', 'fold_', 'forEach_'], { ...SQL, package: 'postgresql-simple' });
sink('Database.PostgreSQL.Simple.Types', ['Query'], { ...SQL, argIndex: 0, package: 'postgresql-simple', vuln: 'SQL Injection (Query constructed from text)' });
sink('Database.MySQL.Simple', ['query', 'execute', 'executeMany', 'query_', 'execute_'], { ...SQL, package: 'mysql-simple' });
sink('Database.SQLite.Simple', ['query', 'execute', 'executeMany', 'query_', 'execute_', 'executeNamed', 'queryNamed', 'fold', 'fold_'], { ...SQL, package: 'sqlite-simple' });
sink('Database.Persist.Sql', ['rawSql', 'rawExecute', 'rawQuery'], { ...SQL, argIndex: 0, package: 'persistent', vuln: 'SQL Injection (raw SQL text)' });
// hasql: the SQL text is the first field of the `Statement` constructor (encoders carry the parameters) and the whole argument of `Session.sql`.
sink('Hasql.Statement', ['Statement'], { ...SQL, argIndex: 0, package: 'hasql', vuln: 'SQL Injection (statement text)', remediation: 'Keep the statement text constant and bind values through the encoder: `Statement "… WHERE id = $1" (E.param …) decoder True`.' });
sink('Hasql.Session', ['sql'], { ...SQL, argIndex: 0, package: 'hasql', vuln: 'SQL Injection (session SQL text)', remediation: 'Use a prepared `Statement` with encoded parameters instead of `sql` with concatenated text.' });

// CWE-918. The URL (or request spec built from it) is the sink.
const SSRF = { family: 'url', cwe: 'CWE-918', severity: 'high', argIndex: 0, vuln: 'Server-Side Request Forgery', remediation: 'Parse the URL, require an allow-listed scheme and host, and reject private or link-local addresses after DNS resolution.' };
// The SEND is the sink, not the parse: `parseRequest url` only builds a Request value, and the host check a defence needs (`host req \`elem\` allowed`)
// can only be written AFTER that parse. A sink on the parse would sit before every such check and report every guarded flow.
sink('Network.HTTP.Simple', ['httpBS', 'httpLBS', 'httpJSON', 'httpNoBody', 'httpSink'], { ...SSRF, package: 'http-conduit' });
sink('Network.HTTP.Conduit', ['simpleHttp'], { ...SSRF, package: 'http-conduit' });
// http-conduit re-exports the http-client senders under its own module names, and conduit-flavoured modules add their own
for (const mod of ['Network.HTTP.Conduit', 'Network.HTTP.Client.Conduit']) sink(mod, ['httpLbs', 'httpNoBody', 'http', 'withResponse', 'responseOpen'], { ...SSRF, argIndex: 0, package: 'http-conduit' });
sink('Network.HTTP.Client', ['httpLbs', 'httpNoBody', 'withResponse', 'responseOpen'], { ...SSRF, argIndex: 0, package: 'http-client' });
// wreq: where the URL sits depends on the function. `get url`, but `getWith opts url` (the first argument is the Options, not the target),
// `customMethod method url`, `customMethodWith method opts url`; the Session forms take the session before the URL.
sink('Network.Wreq', ['get', 'post', 'put', 'delete', 'head', 'options', 'patch'], { ...SSRF, argIndex: 0, package: 'wreq' });
sink('Network.Wreq', ['getWith', 'postWith', 'putWith', 'deleteWith', 'headWith', 'optionsWith', 'patchWith', 'customMethod', 'customPayloadMethod'], { ...SSRF, argIndex: 1, package: 'wreq' });
sink('Network.Wreq', ['customMethodWith', 'customPayloadMethodWith'], { ...SSRF, argIndex: 2, package: 'wreq' });
sink('Network.Wreq.Session', ['get', 'post', 'put', 'delete', 'head', 'options', 'patch'], { ...SSRF, argIndex: 1, package: 'wreq' });
sink('Network.Wreq.Session', ['getWith', 'postWith', 'putWith', 'deleteWith', 'headWith', 'optionsWith', 'patchWith'], { ...SSRF, argIndex: 2, package: 'wreq' });

// CWE-1427. Untrusted text placed in a model request body. The call is an ordinary HTTP body setter, so the
// finding is kept only for a file that shows AI evidence (an AI endpoint, model literal or SDK import):
// haskell-llm.js drops the same flow anywhere else, because there it is just an HTTP body.
const LLM = { family: 'llm-prompt', cwe: 'CWE-1427', severity: 'high', argIndex: 0, vuln: 'Prompt Injection (untrusted text in a model request)', remediation: 'Keep untrusted text out of the system/instruction part of the request, constrain what the model may do with it, and treat the response as untrusted too. An allow-list or length/charset check on the value is a real control; a delimiter in the prompt is not.' };
sink('Network.HTTP.Simple', ['setRequestBodyJSON', 'setRequestBodyLBS', 'setRequestBodyURLEncoded'], { ...LLM, package: 'http-conduit' });
sink('Network.HTTP.Conduit', ['setRequestBodyJSON', 'setRequestBodyLBS'], { ...LLM, package: 'http-conduit' });

// CWE-79. Raw (already-escaped-by-contract) HTML sinks, and Scotty's html response.
const XSS = { family: 'xss', cwe: 'CWE-79', severity: 'high', argIndex: 0, vuln: 'Cross-Site Scripting (unescaped HTML)', remediation: 'Render with the escaping combinator (`toHtml`) instead of the raw/pre-escaped one, or sanitize with an HTML allow-list.' };
sink('Text.Blaze.Html', ['preEscapedToHtml'], { ...XSS, package: 'blaze-html' });
sink('Text.Blaze', ['preEscapedText', 'preEscapedString', 'preEscapedLazyText', 'unsafeByteString', 'unsafeLazyByteString'], { ...XSS, package: 'blaze-html' });
sink('Text.Blaze.Internal', ['preEscapedText', 'preEscapedString', 'preEscapedLazyText', 'unsafeByteString', 'unsafeLazyByteString'], { ...XSS, package: 'blaze-html' });
sink('Text.Blaze.Html5', ['preEscapedToHtml'], { ...XSS, package: 'blaze-html' });
sink('Lucid', ['toHtmlRaw'], { ...XSS, package: 'lucid' });
sink('Lucid.Base', ['toHtmlRaw'], { ...XSS, package: 'lucid' });
sink('Text.Hamlet', ['preEscapedToMarkup'], { ...XSS, package: 'shakespeare' });
// `Yesod` and `Yesod.Core` re-export the blaze pre-escaped constructors, so the same call resolves to those modules
for (const mod of ['Yesod', 'Yesod.Core', 'Yesod.Core.Widget', 'Text.Blaze', 'Text.Blaze.Html', 'Text.Blaze.Html5', 'Text.Blaze.Internal']) {
  sink(mod, ['preEscapedToMarkup', 'preEscapedToHtml'], { ...XSS, package: mod.startsWith('Yesod') ? 'yesod' : 'blaze-html', ...(mod.startsWith('Yesod') ? { framework: 'yesod' } : {}) });
}
sink('Web.Scotty', ['html'], { ...XSS, package: 'scotty', framework: 'scotty', vuln: 'Cross-Site Scripting (HTML response from text)' });
sink('Web.Spock', ['html'], { ...XSS, package: 'Spock', framework: 'spock', vuln: 'Cross-Site Scripting (HTML response from text)' });
sink('Web.Spock.Core', ['html'], { ...XSS, package: 'Spock', framework: 'spock', vuln: 'Cross-Site Scripting (HTML response from text)' });
// A raw WAI response is HTML only when its headers say so: haskell-guards.js `waiHtmlContext` reads the header argument and lowers the finding to
// `info` for another content type (text/plain, application/json), keeps it for text/html, and keeps it with a stated uncertainty when the headers are opaque.
sink('Network.Wai', ['responseLBS', 'responseBuilder'], { ...XSS, argIndex: 2, package: 'wai', framework: 'wai', vuln: 'Cross-Site Scripting (HTML response body from text)' });
sink('Web.Scotty.Trans', ['html'], { ...XSS, package: 'scotty', framework: 'scotty', vuln: 'Cross-Site Scripting (HTML response from text)' });

// HTML assembled by concatenation and written out as text: only when the string being built contains markup (a literal
// "<tag"), because `putStrLn` on its own is not an HTML sink. Medium: the output channel is not proven to be a browser.
const XSS_TEXT = { ...XSS, severity: 'medium', htmlSkeleton: true, vuln: 'Cross-Site Scripting (HTML built by string concatenation)' };
sink('Prelude', ['putStrLn', 'putStr'], XSS_TEXT);
sink('System.IO', ['putStrLn', 'putStr'], XSS_TEXT);
sink('Data.Text.IO', ['putStrLn', 'putStr'], { ...XSS_TEXT, package: 'text' });

// ── more sinks (written from the libraries' documented behaviour) ───────────────────────────────────────────────────────
// CWE-78. The legacy System.Cmd module, Turtle and Shelly. A shell string is parsed by /bin/sh; a program name is not, but a tainted one is arbitrary execution.
sink('System.Cmd', ['system'], { family: 'cmd', cwe: 'CWE-78', severity: 'critical', argIndex: 0, shell: true, package: 'process_legacy', vuln: 'OS Command Injection (shell string)', remediation: 'Do not build a shell command from input. Use `proc`/`callProcess` with a fixed program and pass each value as its own argument.' });
sink('System.Cmd', ['rawSystem'], { family: 'cmd', cwe: 'CWE-78', severity: 'high', argIndex: 0, shell: false, package: 'process_legacy', vuln: 'OS Command Injection (program name)', remediation: 'Use a fixed program name; never take it from input.' });
sink('System.Cmd', ['rawSystem'], { family: 'cmd', cwe: 'CWE-88', severity: 'medium', argIndex: 1, shell: false, argv: true, package: 'process_legacy', vuln: 'Argument Injection (process arguments)', remediation: 'Validate each argument against an allow-list, and put `--` before values that could start with a dash.' });
sink('Turtle', ['shell', 'inshell', 'shells', 'inshells'], { family: 'cmd', cwe: 'CWE-78', severity: 'critical', argIndex: 0, shell: true, package: 'turtle', vuln: 'OS Command Injection (Turtle shell command)', remediation: 'Use `proc`/`procs` with a fixed program and a list of arguments, not a shell string built from input.' });
sink('Turtle', ['proc', 'procs', 'inproc', 'inprocs'], { family: 'cmd', cwe: 'CWE-78', severity: 'high', argIndex: 0, shell: false, package: 'turtle', vuln: 'OS Command Injection (program name)', remediation: 'Use a fixed program name; never take it from input.' });
sink('Turtle', ['proc', 'procs', 'inproc', 'inprocs'], { family: 'cmd', cwe: 'CWE-88', severity: 'medium', argIndex: 1, shell: false, argv: true, package: 'turtle', vuln: 'Argument Injection (process arguments)', remediation: 'Validate each argument against an allow-list, and put `--` before values that could start with a dash.' });
for (const mod of ['Shelly', 'Shelly.Lifted']) {
  sink(mod, ['run', 'run_', 'runFoldLines', 'command', 'command_'], { family: 'cmd', cwe: 'CWE-78', severity: 'high', argIndex: 0, shell: false, package: 'shelly', vuln: 'OS Command Injection (program name)', remediation: 'Use a fixed program name; never take it from input.' });
  sink(mod, ['run', 'run_', 'runFoldLines'], { family: 'cmd', cwe: 'CWE-88', severity: 'medium', argIndex: 1, shell: false, argv: true, package: 'shelly', vuln: 'Argument Injection (process arguments)', remediation: 'Validate each argument against an allow-list, and put `--` before values that could start with a dash.' });
  sink(mod, ['bash', 'bash_', 'bashPipeFail'], { family: 'cmd', cwe: 'CWE-78', severity: 'critical', argIndex: 0, shell: true, package: 'shelly', vuln: 'OS Command Injection (bash script text)', remediation: 'Do not build a script from input. Call the program directly with `run` and a list of arguments.' });
}

// CWE-94. Evaluating Haskell source text at run time (the hint package) runs whatever code the text holds.
sink('Language.Haskell.Interpreter', ['interpret', 'eval', 'runStmt'], { family: 'code', cwe: 'CWE-94', severity: 'critical', argIndex: 0, package: 'hint', vuln: 'Code Injection (Haskell source evaluated at run time)', remediation: 'Do not evaluate text that came from a user. Parse the input into a closed data type and interpret that instead.' });

// CWE-89. HDBC, direct-sqlite, postgresql-libpq, and the persistent backends that re-export rawSql. The query TEXT is the sink; a `?` placeholder with bound values is the safe form.
sink('Database.HDBC', ['run', 'quickQuery', "quickQuery'", 'prepare', 'runRaw'], { ...SQL, argIndex: 1, package: 'HDBC', vuln: 'SQL Injection (HDBC query text)' });
sink('Database.SQLite3', ['exec', 'prepare'], { ...SQL, argIndex: 1, package: 'direct-sqlite', vuln: 'SQL Injection (SQLite statement text)' });
sink('Database.PostgreSQL.LibPQ', ['exec', 'execParams', 'prepare'], { ...SQL, argIndex: 1, package: 'postgresql-libpq', vuln: 'SQL Injection (libpq command text)' });
for (const mod of ['Database.Persist.Postgresql', 'Database.Persist.Sqlite', 'Database.Persist.MySQL']) sink(mod, ['rawSql', 'rawExecute', 'rawQuery'], { ...SQL, argIndex: 0, package: 'persistent-backends', vuln: 'SQL Injection (raw SQL text)' });
// esqueleto re-exports persistent's raw SQL (names read from the 3.6.0.3 Haddock index of Database.Esqueleto.Experimental).
for (const mod of ['Database.Esqueleto', 'Database.Esqueleto.Experimental', 'Database.Esqueleto.Legacy']) sink(mod, ['rawSql', 'rawExecute'], { ...SQL, argIndex: 0, package: 'esqueleto', vuln: 'SQL Injection (raw SQL text)' });

// CWE-918. Req builds a URL from typed pieces, so the HOST is the attacker-steered part; HTTP's request constructors take the URL text.
sink('Network.HTTP.Req', ['https', 'http'], { ...SSRF, argIndex: 0, package: 'req', vuln: 'Server-Side Request Forgery (request host)' });
// `useURI` turns a parsed URI (often one the caller supplied) into the host-and-path pair `req` sends to. The tainted value is the whole URI, which
// names the host: that is the point the request target is chosen. (`req` itself is not a sink: its URL argument is usually built from a fixed host
// and tainted path segments, which `https "host" /: segment` keeps on that host.)
sink('Network.HTTP.Req', ['useURI'], { ...SSRF, argIndex: 0, package: 'req', vuln: 'Server-Side Request Forgery (request target from a parsed URI)' });
sink('Network.HTTP.Req', ['useHttpsURI', 'useHttpURI'], { ...SSRF, argIndex: 0, package: 'req', vuln: 'Server-Side Request Forgery (request target from a parsed URI)' });
sink('Network.HTTP', ['getRequest', 'postRequest', 'headRequest', 'simpleHTTP'], { ...SSRF, argIndex: 0, package: 'HTTP' });

// CWE-601. Redirecting to a location taken from the request sends the user to a site the attacker names.
const REDIRECT = { family: 'redirect', cwe: 'CWE-601', severity: 'medium', argIndex: 0, vuln: 'Open Redirect', remediation: 'Redirect only to a fixed path or to a value found in an allow-list; never to a request value as given.' };
sink('Web.Scotty', ['redirect'], { ...REDIRECT, package: 'scotty', framework: 'scotty' });
sink('Web.Scotty.Trans', ['redirect'], { ...REDIRECT, package: 'scotty', framework: 'scotty' });
sink('Yesod.Core', ['redirect'], { ...REDIRECT, package: 'yesod', framework: 'yesod' });
sink('Yesod.Core', ['redirectWith'], { ...REDIRECT, argIndex: 1, package: 'yesod', framework: 'yesod' });
sink('Yesod', ['redirect'], { ...REDIRECT, package: 'yesod', framework: 'yesod' });
sink('Snap.Core', ['redirect', "redirect'"], { ...REDIRECT, package: 'snap', framework: 'snap' });
sink('Snap', ['redirect', "redirect'"], { ...REDIRECT, package: 'snap', framework: 'snap' });
sink('Web.Spock', ['redirect'], { ...REDIRECT, package: 'Spock', framework: 'spock' });
sink('Happstack.Server', ['seeOther', 'tempRedirect', 'movedPermanently'], { ...REDIRECT, package: 'happstack', framework: 'happstack' });

// CWE-22. The same path operations through the other string types, and the POSIX file calls.
sink('Data.ByteString.Char8', ['readFile', 'writeFile', 'appendFile'], { family: 'path', cwe: 'CWE-22', severity: 'high', argIndex: 0, package: 'bytestring', vuln: 'Path Traversal', remediation: 'Confirm the canonical path stays under an allowed directory before opening it.' });
sink('Data.ByteString.Lazy.Char8', ['readFile', 'writeFile', 'appendFile'], { family: 'path', cwe: 'CWE-22', severity: 'high', argIndex: 0, package: 'bytestring', vuln: 'Path Traversal', remediation: 'Confirm the canonical path stays under an allowed directory before opening it.' });
sink('Data.Text.Lazy.IO', ['readFile', 'writeFile', 'appendFile'], { family: 'path', cwe: 'CWE-22', severity: 'high', argIndex: 0, package: 'text', vuln: 'Path Traversal', remediation: 'Confirm the canonical path stays under an allowed directory before opening it.' });
sink('System.Posix.Files', ['removeLink', 'createSymbolicLink', 'setFileMode', 'setOwnerAndGroup', 'readSymbolicLink'], { family: 'path', cwe: 'CWE-22', severity: 'high', argIndex: 0, package: 'unix', vuln: 'Path Traversal (file operation)', remediation: 'Confirm the canonical path stays under an allowed directory before the operation.' });
sink('System.Posix.Files', ['rename'], { family: 'path', cwe: 'CWE-22', severity: 'high', argIndex: 'all', package: 'unix', vuln: 'Path Traversal (rename)', remediation: 'Confirm both canonical paths stay under an allowed directory.' });
// Serving a file named by the request: the web frameworks' own file responses take a FilePath. (WAI `responseFile status headers path part`
// has the path third; Yesod's `sendFile contentType path` second.)
const PATH_RESPONSE = { family: 'path', cwe: 'CWE-22', severity: 'high', argIndex: 0, vuln: 'Path Traversal (file served from a request-chosen path)', remediation: 'Serve files only from a fixed directory: reject any name containing a path separator or `..` (`takeFileName p == p`), or look the file up in an allow-list.' };
sink('Web.Scotty', ['file'], { ...PATH_RESPONSE, package: 'scotty', framework: 'scotty' });
sink('Web.Scotty.Trans', ['file'], { ...PATH_RESPONSE, package: 'scotty', framework: 'scotty' });
sink('Yesod.Core', ['sendFile', 'sendFilePart'], { ...PATH_RESPONSE, argIndex: 1, package: 'yesod', framework: 'yesod' });
sink('Yesod', ['sendFile', 'sendFilePart'], { ...PATH_RESPONSE, argIndex: 1, package: 'yesod', framework: 'yesod' });
sink('Network.Wai', ['responseFile'], { ...PATH_RESPONSE, argIndex: 2, package: 'wai', framework: 'wai' });
sink('Snap.Core', ['sendFile'], { ...PATH_RESPONSE, package: 'snap', framework: 'snap' });
sink('Snap.Util.FileServe', ['serveFile'], { ...PATH_RESPONSE, package: 'snap-fileserve', framework: 'snap' });
sink('Snap.Util.FileServe', ['serveFileAs'], { ...PATH_RESPONSE, argIndex: 1, package: 'snap-fileserve', framework: 'snap' });

// ── sanitizers (context-specific; `appliesTo` is the family each one actually neutralises) ──
const SAN = [];
const san = (module, names, appliesTo, note, extra = {}) => { for (const e of E(module, names)) SAN.push({ ...e, appliesTo, note, ...extra }); };
san('Text.Blaze.Html', ['toHtml', 'toMarkup', 'text', 'string', 'lazyText'], ['xss'], 'escapes &, <, >, quotes for HTML text/attribute context');
san('Text.Blaze', ['toMarkup', 'toValue', 'text', 'string', 'lazyText'], ['xss'], 'escapes for HTML context');
// Text.Blaze.Html5 and Html4 re-export the escaping combinators, and most files import the element module rather than Text.Blaze.Html
for (const mod of ['Text.Blaze.Html5', 'Text.Blaze.Html4.Strict', 'Text.Blaze.Html4.Transitional', 'Text.Blaze.Html4.FrameSet', 'Text.Blaze.XHtml5', 'Text.Blaze.XHtml1.Strict']) san(mod, ['toHtml', 'toMarkup', 'toValue', 'text', 'string', 'lazyText', 'textValue', 'stringValue'], ['xss'], 'escapes &, <, >, quotes for HTML text/attribute context');
san('Lucid', ['toHtml', 'toHtmlRaw_'], ['xss'], 'Lucid.toHtml escapes');
// blaze-builder's HTML escapers (names read from the 0.4.4.1 Haddock index): a raw WAI body built from them is escaped text. keter's fix for
// its reflected XSS (HSEC-2024-0001) is `toByteString . fromHtmlEscapedByteString` over the Host header.
san('Blaze.ByteString.Builder.Html.Utf8', ['fromHtmlEscapedChar', 'fromHtmlEscapedString', 'fromHtmlEscapedShow', 'fromHtmlEscapedText', 'fromHtmlEscapedLazyText'], ['xss'], 'escapes &, <, >, quotes for HTML text/attribute context', { package: 'blaze-builder' });
san('Blaze.ByteString.Builder.Html.Word', ['fromHtmlEscapedWord', 'fromHtmlEscapedWordList', 'fromHtmlEscapedByteString', 'fromHtmlEscapedLazyByteString'], ['xss'], 'escapes &, <, >, quotes for HTML text/attribute context', { package: 'blaze-builder' });
san('System.FilePath', ['takeFileName', 'takeBaseName'], ['path'], 'drops every directory component');
san('System.FilePath.Posix', ['takeFileName', 'takeBaseName'], ['path'], 'drops every directory component');
// A function whose result is a number or a boolean cannot carry caller text: nothing of the argument survives (`show (length x)`).
const ALL_FAMILIES = ['*'];
san('Prelude', ['length', 'null', 'fromEnum'], ALL_FAMILIES, 'returns a number or boolean: no caller text survives');
san('Data.List', ['length', 'genericLength'], ALL_FAMILIES, 'returns a number: no caller text survives');
san('Data.Foldable', ['length', 'null'], ALL_FAMILIES, 'returns a number or boolean: no caller text survives');
san('Data.Text', ['length'], ALL_FAMILIES, 'returns a number: no caller text survives');
san('Data.ByteString', ['length'], ALL_FAMILIES, 'returns a number: no caller text survives');
san('Data.Char', ['ord'], ALL_FAMILIES, 'returns a number: no caller text survives');
san('Database.PostgreSQL.Simple', ['Only'], [], 'binds a parameter; it is a safe argument position, not a query-text sanitizer');

export const HS_SOURCES = Object.freeze(SRC);
export const HS_SINKS = Object.freeze(SINK);
export const HS_SANITIZERS = Object.freeze(SAN);


// ── logging sinks (HS-004 sensitive-data logging) ─────────────────────────────
// argIndex is the position of the MESSAGE (not the handle / level).
export const HS_LOG_SINKS = Object.freeze([
  ...E('Prelude', ['putStrLn', 'putStr', 'print']).map((e) => ({ ...e, argIndex: 0, channel: 'stdout' })),
  ...E('System.IO', ['putStrLn', 'putStr', 'print']).map((e) => ({ ...e, argIndex: 0, channel: 'stdout' })),
  ...E('System.IO', ['hPutStrLn', 'hPutStr', 'hPrint']).map((e) => ({ ...e, argIndex: 1, channel: 'handle' })),
  ...E('Data.Text.IO', ['putStrLn', 'putStr', 'hPutStrLn', 'hPutStr']).map((e) => ({ ...e, argIndex: e.name.startsWith('h') ? 1 : 0, channel: 'stdout' })),
  ...E('Prelude', ['appendFile']).map((e) => ({ ...e, argIndex: 1, channel: 'file' })),
  ...E('System.IO', ['appendFile']).map((e) => ({ ...e, argIndex: 1, channel: 'file' })),
  ...E('Debug.Trace', ['trace', 'traceShow', 'traceM', 'traceShowM', 'traceShowId', 'traceId']).map((e) => ({ ...e, argIndex: 0, channel: 'trace' })),
  ...E('Control.Monad.Logger', ['logDebugN', 'logInfoN', 'logWarnN', 'logErrorN', 'logOtherN']).map((e) => ({ ...e, argIndex: 0, channel: 'logger' })),
  // printf is variadic: the format string is argument 0 and every later argument is a value interpolated into the message
  ...E('Text.Printf', ['printf']).map((e) => ({ ...e, argIndex: 0, argFrom: 0, channel: 'stdout' })),
  ...E('Text.Printf', ['hPrintf']).map((e) => ({ ...e, argIndex: 1, argFrom: 1, channel: 'handle' })),
  ...E('Katip', ['logFM', 'logTM', 'logItem']).map((e) => ({ ...e, argIndex: 1, channel: 'logger' })),
  ...E('System.Log.Logger', ['debugM', 'infoM', 'noticeM', 'warningM', 'errorM', 'criticalM']).map((e) => ({ ...e, argIndex: 1, channel: 'logger' })),
  // fast-logger: the logger set is argument 0, the message argument 1
  ...E('System.Log.FastLogger', ['pushLogStr', 'pushLogStrLn']).map((e) => ({ ...e, argIndex: 1, channel: 'logger' })),
]);

// Library surfaces the structural rules (haskell-security-rules.js) look for; registering them here makes
// the IR qualify these names through imports exactly as it does for the taint models.
export const HS_RULE_APIS = Object.freeze([
  ...E('Crypto.Hash', ['hash', 'hashWith', 'hashlazy']),
  ...E('Crypto.Hash.MD5', ['hash', 'hashlazy']), ...E('Crypto.Hash.SHA1', ['hash', 'hashlazy']),
  ...E('Crypto.Hash.SHA256', ['hash', 'hashlazy']), ...E('Crypto.Hash.SHA512', ['hash', 'hashlazy']),
  ...E('Data.Digest.Pure.MD5', ['md5']),
  // SHA 1.6.4.4: the digests, and the HMACs a written-out PBKDF2 is built on (the rule layer recognises that construction by its calls)
  ...E('Data.Digest.Pure.SHA', ['sha1', 'sha256', 'sha512', 'hmacSha224', 'hmacSha256', 'hmacSha384', 'hmacSha512', 'bytestringDigest', 'showDigest']),
  ...E('Crypto.Cipher.Types', ['makeIV', 'ecbEncrypt', 'ecbDecrypt', 'nullIV', 'cbcEncrypt', 'cbcDecrypt']),
  ...E('Crypto.Cipher.ChaChaPoly1305', ['nonce12', 'nonce8']),
  ...E('Crypto.KDF.PBKDF2', ['generate', 'fastPBKDF2_SHA1', 'fastPBKDF2_SHA256', 'fastPBKDF2_SHA512']),
  ...E('System.Random', ['randomRIO', 'randomIO', 'newStdGen', 'getStdGen', 'mkStdGen', 'randomR', 'random', 'randoms', 'randomRs', 'getStdRandom', 'uniformR', 'uniform', 'initStdGen']),
  // mwc-random and splitmix are statistical generators, not CSPRNGs (createSystemRandom only seeds from the OS)
  ...E('System.Random.MWC', ['uniformR', 'uniform', 'uniformRM', 'uniformM', 'createSystemRandom', 'create', 'initialize', 'withSystemRandom', 'withSystemRandomST']),
  ...E('System.Random.SplitMix', ['nextWord64', 'nextInt', 'nextDouble', 'mkSMGen', 'newSMGen', 'initSMGen']),
  // mutable cells (haskell-ir.js CELL_OPS): named here so the IR qualifies them whichever wildcard imports a module has
  ...E('Data.IORef', ['newIORef', 'readIORef', 'writeIORef', 'modifyIORef', "modifyIORef'", 'atomicWriteIORef']),
  ...E('Control.Concurrent.MVar', ['newMVar', 'newEmptyMVar', 'putMVar', 'takeMVar', 'readMVar', 'modifyMVar_', 'swapMVar']),
  ...E('Control.Concurrent', ['newMVar', 'newEmptyMVar', 'putMVar', 'takeMVar', 'readMVar', 'modifyMVar_']),
  ...E('Control.Concurrent.STM', ['atomically', 'newTVar', 'newTVarIO', 'readTVar', 'readTVarIO', 'writeTVar', 'modifyTVar', "modifyTVar'"]),
  ...E('Control.Concurrent.STM.TVar', ['newTVar', 'newTVarIO', 'readTVar', 'readTVarIO', 'writeTVar', 'modifyTVar', "modifyTVar'"]),
  ...E('Data.STRef', ['newSTRef', 'readSTRef', 'writeSTRef', 'modifySTRef', "modifySTRef'"]),
  ...E('Crypto.Random', ['getRandomBytes']), ...E('System.Entropy', ['getEntropy']),
  ...E('Network.Wai', ['strictRequestBody', 'lazyRequestBody']),
  ...E('Data.Time.Clock.POSIX', ['getPOSIXTime']), ...E('Data.Time.Clock', ['getCurrentTime']), ...E('System.CPUTime', ['getCPUTime']),
  ...E('System.IO', ['getContents', 'hGetContents', 'appendFile']),
  ...E('Data.ByteString', ['getContents', 'hGetContents', 'replicate']), ...E('Data.ByteString.Char8', ['getContents', 'hGetContents', 'replicate']),
  ...E('Data.ByteString.Lazy', ['getContents', 'hGetContents', 'take', 'replicate']), ...E('Data.ByteString.Lazy.Char8', ['getContents', 'hGetContents', 'take']),
  ...E('Data.Text.IO', ['getContents', 'hGetContents']), ...E('Data.Text.Lazy.IO', ['getContents', 'hGetContents']),
  ...E('Data.Text', ['replicate', 'take']), ...E('Data.Vector', ['replicate']),
  ...E('Web.Cookie', ['defaultSetCookie']),
  // session cookies set without the flags: scotty-cookie's helper builds a cookie with no Secure and no HttpOnly; a Set-Cookie header written by hand
  ...E('Web.Scotty.Cookie', ['setSimpleCookie', 'makeSimpleCookie']),
  ...E('Network.HTTP.Types.Header', ['hSetCookie']), ...E('Network.HTTP.Types', ['hSetCookie']),
  ...E('Servant.Auth.Server', ['defaultCookieSettings']),
  // unbounded reads: a request body drained into memory, a socket read in a loop
  ...E('Network.Wai.Conduit', ['sourceRequestBody']), ...E('Network.Wai', ['getRequestBodyChunk', 'requestBody', 'requestBodyLength']),
  ...E('Data.Conduit.Binary', ['sinkLbs', 'take', 'isolate']), ...E('Data.Conduit.Combinators', ['sinkLazy', 'sinkLazyBuilder', 'take', 'takeE']),
  ...E('Network.Socket.ByteString', ['recv', 'recvFrom']), ...E('Network.Socket.ByteString.Lazy', ['recv', 'getContents']), ...E('System.IO', ['hGetSome', 'hGetLine']),
  // partial functions that raise on an empty or short input, and the Map lookup that raises on a missing key
  ...E('Prelude', ['head', 'tail', 'last', 'init', 'maximum', 'minimum', 'foldr1', 'foldl1', 'read', 'toEnum', 'succ', 'pred', 'cycle']),
  ...E('Data.List', ['head', 'tail', 'last', 'init', 'maximum', 'minimum', 'foldr1', 'foldl1', 'maximumBy', 'minimumBy', '!!', 'genericIndex']),
  ...E('Data.Foldable', ['maximum', 'minimum', 'foldr1', 'foldl1', 'maximumBy', 'minimumBy']),
  ...E('Data.Map', ['!', 'findMin', 'findMax', 'deleteFindMin', 'elemAt']), ...E('Data.Map.Strict', ['!', 'findMin', 'findMax', 'deleteFindMin', 'elemAt']),
  ...E('Data.HashMap.Strict', ['!']), ...E('Data.IntMap', ['!']), ...E('Data.IntMap.Strict', ['!']), ...E('Data.Set', ['findMin', 'findMax', 'elemAt']),
  ...E('Data.Text', ['head', 'last', 'tail', 'init', 'maximum', 'minimum', 'index']),
  ...E('Data.Maybe', ['fromJust']),
  ...E('Web.JWT', ['hmacSecret', 'secret']), ...E('Servant.Auth.Server', ['fromSecret']), ...E('Web.ClientSession', ['initKey']),
  ...E('Network.HTTP.Client.TLS', ['mkManagerSettings']), ...E('OpenSSL.Session', ['contextSetVerificationMode']),
  ...E('Text.XML.HXT.Core', ['withSubstDTDEntities']),
  ...E('System.IO.Unsafe', ['unsafePerformIO', 'unsafeInterleaveIO', 'unsafeDupablePerformIO']),
  ...E('Unsafe.Coerce', ['unsafeCoerce']),
]);


// ── web framework surface (HS-006) ─────────────────────────────────────────────
// Route registration, middleware and the credential/rejection primitives the web analyser keys on.
export const HS_WEB_MODEL_VERSION = 'haskell-web-models/1';
export const HS_WEB_FRAMEWORKS = Object.freeze({
  scotty: { modules: ['Web.Scotty', 'Web.Scotty.Trans'], package: 'scotty', tested: ['0.12', '0.20'], routeFns: ['get', 'post', 'put', 'delete', 'patch', 'options', 'addroute', 'matchAny'] },
  wai: { modules: ['Network.Wai', 'Network.Wai.Handler.Warp'], package: 'wai', tested: ['3.2'] },
  servant: { modules: ['Servant', 'Servant.API', 'Servant.Server', 'Servant.Auth', 'Servant.Auth.Server'], package: 'servant-server', tested: ['0.19', '0.20'] },
  yesod: { modules: ['Yesod', 'Yesod.Core', 'Yesod.Auth'], package: 'yesod', tested: ['1.6'] },
});
export const HS_WEB_APIS = Object.freeze([
  ...E('Web.Scotty', ['get', 'post', 'put', 'delete', 'patch', 'options', 'addroute', 'matchAny', 'middleware', 'scotty', 'scottyApp', 'status', 'finish', 'raise', 'raiseStatus', 'redirect', 'text', 'json', 'html', 'file', 'setHeader', 'header', 'headers', 'param', 'params', 'captureParam', 'queryParam', 'formParam', 'body', 'jsonData', 'files', 'rescue', 'liftIO', 'notFound', 'setMaxRequestBodySize']),
  ...E('Web.Scotty.Trans', ['get', 'post', 'put', 'delete', 'patch', 'middleware', 'scottyT', 'status', 'finish', 'raise', 'raiseStatus', 'redirect', 'text', 'json', 'html', 'header', 'param', 'captureParam', 'queryParam', 'formParam', 'body', 'jsonData', 'setMaxRequestBodySize']),
  ...E('Network.Wai', ['pathInfo', 'requestMethod', 'requestHeaders', 'responseLBS', 'queryString', 'rawPathInfo']),
  ...E('Network.Wai.Handler.Warp', ['run', 'runSettings']),
  ...E('Network.HTTP.Types', ['status200', 'status201', 'status400', 'status401', 'status403', 'status404', 'unauthorized401', 'forbidden403', 'methodGet', 'methodPost', 'methodPut', 'methodDelete', 'hAuthorization', 'hCookie']),
  ...E('Network.Wai.Middleware.HttpAuth', ['basicAuth', 'extractBasicAuth']),
  ...E('Yesod.Core', ['requireAuthId', 'requireAuth', 'maybeAuthId', 'maybeAuth', 'permissionDenied', 'notAuthenticated', 'lookupHeader', 'lookupBearerAuth', 'lookupBasicAuth', 'lookupGetParam', 'lookupPostParam', 'runInputPost', 'runInputGet', 'getYesod', 'redirect']),
  ...E('Yesod', ['requireAuthId', 'requireAuth', 'maybeAuthId', 'maybeAuth', 'permissionDenied', 'notAuthenticated', 'lookupHeader', 'lookupBearerAuth', 'lookupBasicAuth']),
  ...E('Yesod.Auth', ['requireAuthId', 'requireAuth', 'maybeAuthId', 'maybeAuth', 'isAdmin']),
  ...E('Servant', ['throwError', 'err401', 'err403', 'err404']),
  ...E('Servant.Server', ['throwError', 'err401', 'err403', 'err404', 'serve']),
  ...E('Web.JWT', ['decodeAndVerifySignature', 'decode', 'verify']),
  ...E('Web.Cookie', ['parseCookies']),
  ...E('Control.Monad.Except', ['throwError']),
  ...E('Control.Exception', ['throwIO', 'throw']),
]);

const API_INDEX = new Map();
for (const s of [...SRC, ...SINK, ...SAN, ...HS_LOG_SINKS, ...HS_RULE_APIS, ...HS_WEB_APIS]) { const k = q(s.module, s.name); if (!API_INDEX.has(k)) API_INDEX.set(k, []); API_INDEX.get(k).push(s); }
const NAME_TO_MODULES = new Map();
for (const s of [...SRC, ...SINK, ...SAN, ...HS_LOG_SINKS, ...HS_RULE_APIS, ...HS_WEB_APIS]) { if (!NAME_TO_MODULES.has(s.name)) NAME_TO_MODULES.set(s.name, new Set()); NAME_TO_MODULES.get(s.name).add(s.module); }

export const isKnownApi = (module, name) => API_INDEX.has(q(module, name));
const SOURCE_QNAMES = new Set(SRC.map((e) => q(e.module, e.name)));
export const isSourceApi = (qualified) => SOURCE_QNAMES.has(qualified);
const SOURCE_INFO = new Map(SRC.map((e) => [q(e.module, e.name), { label: e.label, provenance: e.provenance }]));
export const sourceInfo = (qualified) => SOURCE_INFO.get(qualified) || null;
export const modelsFor = (qualified) => API_INDEX.get(qualified) || [];

/**
 * A call whose import is a wildcard among several (`import Web.Scotty` + `import Data.Text`) cannot be
 * attributed to one module by the IR alone. If EXACTLY ONE candidate module is one this registry
 * models for that name, use it, and report that the choice rests on the registry, not on the import list.
 * Zero or several modelled candidates stay unresolved (returns null): the name is never guessed.
 */
export function qualifyAmbiguous(name, candidateModules) {
  const hits = (candidateModules || []).filter((m) => isKnownApi(m, name));
  return hits.length === 1 ? { module: hits[0], viaRegistry: true } : null;
}

/**
 * The module this registry knows a library function by, given what the compiler says about it (`scripts/hie-export`): the module that
 * DEFINES it and the unit (package) it comes from. The registry is keyed by the module a project imports, which for a re-exported name
 * is not the defining one. The defining module is used when the registry models it; otherwise the package's modelled modules are
 * searched, and exactly one of them must model the name. A unit the registry does not know, or several modelled modules, is null.
 */
// A unit id is `<package>-<version>` (`process-1.6.18.0`), optionally followed by a store hash (`text-2.0.2-1a2b3c4d`), or a bare name
// (`base`, `main`). The package is what is left after dropping a trailing hash and then a trailing version: split, not a pattern.
const isVersionPart = (p) => p.length > 0 && p.length <= 64 && p.split('.').every((d) => d.length > 0 && [...d].every((ch) => ch >= '0' && ch <= '9'));
const isHashPart = (p) => p.length >= 8 && p.length <= 128 && [...p.toLowerCase()].every((ch) => (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) && !isVersionPart(p);
export function packageOfUnit(unit) {
  const parts = String(unit).split('-');
  if (parts.length > 1 && isHashPart(parts[parts.length - 1])) parts.pop();
  if (parts.length > 1 && isVersionPart(parts[parts.length - 1])) parts.pop();
  return parts.join('-');
}

export function catalogModuleFor(definingModule, name, unit) {
  if (isKnownApi(definingModule, name)) return definingModule;
  const pkg = typeof unit === 'string' ? packageOfUnit(unit) : null;
  const def = pkg && Object.hasOwn(HS_PACKAGES, pkg) ? HS_PACKAGES[pkg] : null;
  if (!def) return null;
  const hits = def.modules.filter((m) => isKnownApi(m, name));
  return hits.length === 1 ? hits[0] : null;
}

/** Which package a module belongs to, with the versions the models were written against. */
export function packageOfModule(module) {
  for (const [pkg, def] of Object.entries(HS_PACKAGES)) if (def.modules.includes(module)) return { package: pkg, tested: def.tested };
  return null;
}

/**
 * Tested-version status for a package. Absent version data is `unknown`, never `ok`.
 * @returns {'tested'|'untested-version'|'unknown-version'|'unmodelled-package'}
 */
export function modelStatus(pkg, version) {
  const def = HS_PACKAGES[pkg];
  if (!def) return 'unmodelled-package';
  if (!version) return 'unknown-version';
  return def.tested.some((t) => String(version) === t || String(version).startsWith(`${t}.`)) ? 'tested' : 'untested-version';
}
