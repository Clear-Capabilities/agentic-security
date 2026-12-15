#!/usr/bin/env python3
# Syntax-tree facts for Python repairs. Standard library only (ast), Python 3.8+.
#
# Reads one JSON request on stdin, writes one JSON answer on stdout. Three modes:
#
#   facts   {mode, source, line}
#           The import bindings of the module (local name -> qualified name), the names each function binds itself, and every
#           call whose span covers `line`, with its resolved qualified name, the exact span of the call, its callee, each positional
#           argument and each keyword (offsets in UTF-16 code units, the unit JavaScript strings index by), whether its value is
#           used, and for a command argument the pieces it is built from (literal text and expressions). Also: every module an
#           import statement names anywhere in the file; per call, the statement holding it and, for `name.method(...)`, the call
#           the receiver was made by, followed through assignments in the same scope (`receiverOrigin`, e.g. `sqlite3.connect`);
#           per argument, a call it is (`call`) or the one call a plain name was assigned from before the line (`nameOrigin`).
#   password {mode, source, line}
#           The password-hash migration facts: the module-level function holding `line` when its body is a single
#           `return hashlib.<md5|sha1>(<param>.encode()).hexdigest()`, and every use of it classified (comparison, store, other).
#   check   {mode, before, after, lines, target}
#           Parses `after` with the project's grammar (`target`, [major, minor]) without executing it, and compares every statement
#           that does not span one of `lines` with the same statement of `before`, ignoring positions. Answers what differs.
#
# Nothing here imports, compiles to bytecode or runs the code it reads.
import ast
import json
import sys


def utf16_offsets(source):
    """Map (line, utf8 byte column) to a UTF-16 offset into the whole source."""
    lines = source.splitlines(keepends=True)
    starts = []
    total = 0
    for ln in lines:
        starts.append(total)
        total += len(ln.encode('utf-16-le')) // 2

    def at(lineno, col_bytes):
        if lineno - 1 >= len(lines):
            return total
        text = lines[lineno - 1]
        prefix = text.encode('utf-8')[:col_bytes].decode('utf-8', errors='ignore')
        return starts[lineno - 1] + len(prefix.encode('utf-16-le')) // 2
    return at


def span(at, node):
    return [at(node.lineno, node.col_offset), at(node.end_lineno, node.end_col_offset)]


def dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return '.'.join(reversed(parts))
    return None


def module_bindings(tree):
    """Import bindings at module level. A name bound twice, or also bound by a non-import statement, is ambiguous (None)."""
    binds = {}
    other = set()

    def bind(name, q):
        if name in binds and binds[name] != q:
            binds[name] = None
        else:
            binds[name] = q
    for st in tree.body:
        if isinstance(st, ast.Import):
            for a in st.names:
                if a.asname:
                    bind(a.asname, a.name)
                else:
                    top = a.name.split('.')[0]
                    bind(top, top)
        elif isinstance(st, ast.ImportFrom):
            if st.level:
                continue
            for a in st.names:
                if a.name == '*':
                    continue
                bind(a.asname or a.name, (st.module or '') + '.' + a.name)
        else:
            for n in ast.walk(st):
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                    other.add(n.id)
                elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n in tree.body:
                    other.add(n.name)
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                other.add(st.name)
    for name in other:
        if name in binds:
            binds[name] = None
    return binds


def local_names(fn):
    """Names a function binds itself: parameters, assignment targets, nested defs, imports, loop and with targets."""
    names = set()
    a = fn.args
    for p in list(getattr(a, 'posonlyargs', [])) + list(a.args) + list(a.kwonlyargs):
        names.add(p.arg)
    if a.vararg:
        names.add(a.vararg.arg)
    if a.kwarg:
        names.add(a.kwarg.arg)
    for n in ast.walk(fn):
        if n is fn:
            continue
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
            names.add(n.id)
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(n.name)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for al in n.names:
                names.add((al.asname or al.name).split('.')[0])
    return names


def enclosing_functions(tree, line):
    out = []

    def visit(node, chain):
        for ch in ast.iter_child_nodes(node):
            if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) and ch.lineno <= line <= ch.end_lineno:
                visit(ch, chain + [ch])
            elif hasattr(ch, 'lineno') and ch.lineno <= line <= getattr(ch, 'end_lineno', ch.lineno):
                visit(ch, chain)
            elif not hasattr(ch, 'lineno'):
                visit(ch, chain)
        if chain and not out:
            out.extend(chain)
    visit(tree, [])
    return out


def resolve(callee, binds, shadow):
    d = dotted(callee)
    if not d:
        return None, None
    root = d.split('.')[0]
    if root in shadow:
        return None, 'shadowed'
    if root not in binds:
        return None, 'unbound'
    q = binds[root]
    if q is None:
        return None, 'ambiguous'
    rest = d[len(root):]
    return q + rest, None


def imported_modules(tree):
    """Every module an import statement names, anywhere in the file (function bodies and try blocks included)."""
    mods = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                mods.add(a.name)
        elif isinstance(n, ast.ImportFrom) and not n.level and n.module:
            mods.add(n.module)
    return sorted(mods)


def function_imports(fn):
    """Import bindings a function makes itself (`import sqlite3` inside the body)."""
    out = {}
    for n in ast.walk(fn):
        if isinstance(n, ast.Import):
            for a in n.names:
                out[a.asname or a.name.split('.')[0]] = a.name if a.asname else a.name.split('.')[0]
        elif isinstance(n, ast.ImportFrom) and not n.level and n.module:
            for a in n.names:
                if a.name != '*':
                    out[a.asname or a.name] = n.module + '.' + a.name
    return out


def receiver_origin(call, scope, binds, line, depth=0):
    """Where the receiver of `name.method(...)` came from, followed through assignments in the same scope:
    `cur = conn.cursor()`, `conn = sqlite3.connect(...)`, `with db.connect() as conn:`. Returns the qualified name of the call that
    made it (for example `sqlite3.connect`), or None when the chain leaves the scope, forks, or cannot be resolved."""
    if depth > 6:
        return None
    node = call
    while isinstance(node, ast.Await):
        node = node.value
    if not isinstance(node, ast.Call):
        return None
    f = node.func
    local_imports = function_imports(scope) if not isinstance(scope, ast.Module) else {}
    d = dotted(f)
    if d:
        root = d.split('.')[0]
        q = local_imports.get(root) or (binds.get(root) if root in binds else None)
        if q and root not in assigned_names(scope):
            return q + d[len(root):]
    if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
        made = assignment_values(scope, f.value.id, line)
        if len(made) != 1:
            return None
        return receiver_origin(made[0], scope, binds, line, depth + 1)
    if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Call):
        return receiver_origin(f.value, scope, binds, line, depth + 1)
    return None


def assigned_names(scope):
    names = set()
    for n in ast.walk(scope):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
            names.add(n.id)
    return names


def assignment_values(scope, name, line):
    """The distinct right-hand sides that bind `name` in this scope before `line` (plain assignment or `with ... as name`)."""
    out = []
    seen = set()
    for n in ast.walk(scope):
        if getattr(n, 'lineno', line + 1) > line:
            continue
        vals = []
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and n.targets[0].id == name:
            vals.append(n.value)
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.target.id == name and n.value is not None:
            vals.append(n.value)
        elif isinstance(n, (ast.With, ast.AsyncWith)):
            for it in n.items:
                if isinstance(it.optional_vars, ast.Name) and it.optional_vars.id == name:
                    vals.append(it.context_expr)
        elif isinstance(n, (ast.AugAssign, ast.For, ast.AsyncFor)):
            t = n.target
            if isinstance(t, ast.Name) and t.id == name:
                return [None, None]
        for v in vals:
            k = ast.dump(v)
            if k not in seen:
                seen.add(k)
                out.append(v)
    return out


def enclosing_stmt(node, parents):
    """The innermost statement holding `node`: its first line and column (where a statement can be inserted before it)."""
    p = node
    while p is not None and not isinstance(p, ast.stmt):
        p = parents.get(p)
    if p is None:
        return None
    return {'line': p.lineno, 'col': p.col_offset, 'kind': type(p).__name__}


def simple_expr(node):
    """A name, an attribute path, a constant or a subscript of those: evaluating it twice gives the same value, with no call."""
    if isinstance(node, (ast.Name, ast.Constant)):
        return True
    if isinstance(node, ast.Attribute):
        return simple_expr(node.value)
    if isinstance(node, ast.Subscript):
        return simple_expr(node.value) and simple_expr(node.slice)
    return False


def call_facts(node, at, binds, shadow):
    q, why = resolve(node.func, binds, shadow)
    return {'qname': q, 'unresolved': why, 'span': span(at, node), 'nargs': len(node.args), 'keywords': len(node.keywords),
            'args': [span(at, x) for x in node.args], 'simpleArgs': all(simple_expr(x) for x in node.args) and not any(isinstance(x, ast.Starred) for x in node.args)}


def name_origin(name_node, scope, binds, shadow, line, at):
    """For an argument that is a plain name: the one call assigned to it in the same scope before this line, if exactly one."""
    vals = assignment_values(scope, name_node.id, line)
    if len(vals) != 1 or not isinstance(vals[0], ast.Call):
        return {'assignments': len(vals)}
    v = vals[0]
    return {'assignments': 1, 'line': v.lineno, 'call': call_facts(v, at, binds, shadow)}


def pieces(node, at, src):
    """The command text as pieces: {lit: text} or {expr: span, fmt: bool}. None when the shape is not literal text plus values."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [{'lit': node.value}]
    if isinstance(node, ast.JoinedStr):
        out = []
        for v in node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                out.append({'lit': v.value})
            elif isinstance(v, ast.FormattedValue) and v.conversion == -1 and v.format_spec is None:
                out.append({'expr': span(at, v.value), 'fmt': True})
            else:
                return None
        return out
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = pieces(node.left, at, src)
        right = pieces(node.right, at, src)
        if left is None or right is None:
            return None
        return left + right
    if isinstance(node, (ast.Name, ast.Attribute, ast.Subscript, ast.Call)):
        return [{'expr': span(at, node), 'fmt': False}]
    return None


def facts(req):
    source = req['source']
    line = int(req['line'])
    try:
        tree = ast.parse(source)
    except SyntaxError as e:
        return {'ok': False, 'error': 'syntax: %s (line %s)' % (e.msg, e.lineno)}
    at = utf16_offsets(source)
    binds = module_bindings(tree)
    fns = enclosing_functions(tree, line)
    shadow = set()
    for fn in fns:
        if not isinstance(fn, ast.Lambda):
            shadow |= local_names(fn)
        else:
            for p in fn.args.args:
                shadow.add(p.arg)
    parents = {}
    for n in ast.walk(tree):
        for ch in ast.iter_child_nodes(n):
            parents[ch] = n
    calls = []
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call) or not (n.lineno <= line <= n.end_lineno):
            continue
        q, why = resolve(n.func, binds, shadow)
        par = parents.get(n)
        args = []
        scope = fns[-1] if fns and not isinstance(fns[-1], ast.Lambda) else tree
        for a in n.args:
            # A command held in a variable, an attribute or a call result is built somewhere else: no pieces for it here.
            whole = isinstance(a, (ast.Constant, ast.JoinedStr, ast.BinOp))
            args.append({'span': span(at, a), 'starred': isinstance(a, ast.Starred), 'pieces': pieces(a, at, source) if whole else None,
                         'isList': isinstance(a, (ast.List, ast.Tuple)),
                         'name': a.id if isinstance(a, ast.Name) else None,
                         'const': a.value if isinstance(a, ast.Constant) and isinstance(a.value, (str, bool, int, float)) else None,
                         'call': call_facts(a, at, binds, shadow) if isinstance(a, ast.Call) else None,
                         'nameOrigin': name_origin(a, scope, binds, shadow, line, at) if isinstance(a, ast.Name) else None})
        kws = []
        for k in n.keywords:
            v = k.value
            kws.append({'name': k.arg, 'span': span(at, k), 'valueSpan': span(at, v),
                        'const': v.value if isinstance(v, ast.Constant) and isinstance(v.value, (str, bool, int, float, type(None))) else None,
                        'isConst': isinstance(v, ast.Constant)})
        calls.append({
            'span': span(at, n), 'funcSpan': span(at, n.func), 'line': n.lineno, 'endLine': n.end_lineno,
            'qname': q, 'unresolved': why, 'dotted': dotted(n.func),
            'attrSpan': ([at(n.func.end_lineno, n.func.end_col_offset) - len(n.func.attr.encode('utf-16-le')) // 2,
                          at(n.func.end_lineno, n.func.end_col_offset)] if isinstance(n.func, ast.Attribute) else None),
            'args': args, 'keywords': kws,
            'receiverOrigin': (receiver_origin(n.func.value if isinstance(n.func.value, ast.Call) else ast.Call(func=ast.Attribute(value=n.func.value, attr='_', ctx=ast.Load()), args=[], keywords=[]), (fns[-1] if fns and not isinstance(fns[-1], ast.Lambda) else tree), binds, line)
                               if isinstance(n.func, ast.Attribute) and isinstance(n.func.value, (ast.Name, ast.Call)) else None),
            'stmt': enclosing_stmt(n, parents),
            'resultUsed': not isinstance(par, ast.Expr),
            'awaited': isinstance(par, ast.Await),
        })
    calls.sort(key=lambda c: c['span'][0])
    # Where an import can be added: after the module docstring, __future__ imports and the leading import block.
    insert_line = 0
    for i, st in enumerate(tree.body):
        if i == 0 and isinstance(st, ast.Expr) and isinstance(getattr(st, 'value', None), ast.Constant) and isinstance(st.value.value, str):
            insert_line = st.end_lineno
            continue
        if isinstance(st, (ast.Import, ast.ImportFrom)):
            insert_line = st.end_lineno
            continue
        break
    return {'ok': True, 'bindings': {k: v for k, v in binds.items()}, 'shadowed': sorted(shadow),
            'calls': calls, 'importInsertAfterLine': insert_line, 'importedModules': imported_modules(tree),
            'python': '%d.%d' % sys.version_info[:2]}


def module_name_for(tree, binds, module):
    """The local name bound to `module` at module level (`import hashlib as h` gives h), and whether its plain name is free."""
    local = None
    for k, v in binds.items():
        if v == module:
            local = k if local is None or k == module else local
    taken = module in binds and binds[module] != module
    if not taken:
        for n in ast.walk(tree):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.id == module:
                taken = True
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == module:
                taken = True
    return {'local': local, 'plainFree': not taken}


def password(req):
    """The password-hash migration facts (deterministic-fix.js passwordRecipe): the one module-level function the finding is in,
    when its whole body is `return hashlib.<md5|sha1>(<param>.encode()).hexdigest()` (aliases and hashlib.new resolved), and every
    use of that function, classified: a comparison to rewrite into verify_password, a store or return of a new hash, or other."""
    source = req['source']
    line = int(req['line'])
    try:
        tree = ast.parse(source)
    except SyntaxError as e:
        return {'ok': False, 'error': 'syntax: %s (line %s)' % (e.msg, e.lineno)}
    at = utf16_offsets(source)
    binds = module_bindings(tree)
    no = lambda why: {'ok': True, 'shape': None, 'why': why}
    fn = None
    for st in tree.body:
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)) and st.lineno <= line <= st.end_lineno:
            fn = st
    if fn is None:
        return no('the finding is not inside a module-level function')
    if isinstance(fn, ast.AsyncFunctionDef) or fn.decorator_list:
        return no('the function is async or decorated')
    a = fn.args
    if len(a.args) != 1 or a.posonlyargs or a.kwonlyargs or a.vararg or a.kwarg or a.defaults:
        return no('the function does not take exactly one plain parameter')
    param = a.args[0].arg
    body = list(fn.body)
    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], 'value', None), ast.Constant) and isinstance(body[0].value.value, str):
        body = body[1:]
    if len(body) != 1 or not isinstance(body[0], ast.Return) or body[0].value is None:
        return no('the function body is not a single return statement')
    r = body[0].value
    if not (isinstance(r, ast.Call) and isinstance(r.func, ast.Attribute) and r.func.attr == 'hexdigest' and not r.args and not r.keywords):
        return no('the return value is not a .hexdigest() of a hash')
    h = r.func.value
    if not isinstance(h, ast.Call) or h.keywords:
        return no('the hash call is not a plain hashlib call')
    shadow = local_names(fn)
    q, _ = resolve(h.func, binds, shadow)
    if q in ('hashlib.md5', 'hashlib.sha1') and len(h.args) == 1:
        algo, data = q.split('.')[1], h.args[0]
    elif q == 'hashlib.new' and len(h.args) == 2 and isinstance(h.args[0], ast.Constant) and h.args[0].value in ('md5', 'sha1'):
        algo, data = h.args[0].value, h.args[1]
    else:
        return no('the hash is not hashlib md5 or sha1')
    if not (isinstance(data, ast.Call) and isinstance(data.func, ast.Attribute) and data.func.attr == 'encode'
            and isinstance(data.func.value, ast.Name) and data.func.value.id == param and not data.keywords):
        return no('the hashed value is not <param>.encode(), so the legacy digest could not be recomputed exactly')
    if data.args and not (len(data.args) == 1 and isinstance(data.args[0], ast.Constant) and str(data.args[0].value).lower().replace('_', '-') in ('utf-8', 'utf8')):
        return no('the password is encoded with something other than UTF-8')
    name = fn.name
    parents = {}
    for n in ast.walk(tree):
        for ch in ast.iter_child_nodes(n):
            parents[ch] = n
    # Names a function rebinds locally hide the module-level function: a use there is not a use of it.
    def scope_rebinds(node):
        p = parents.get(node)
        while p is not None:
            if isinstance(p, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) and p is not fn:
                if name in (local_names(p) if not isinstance(p, ast.Lambda) else {x.arg for x in p.args.args}):
                    return True
            p = parents.get(p)
        return False
    uses = []
    other_defs = 0
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == name and n is not fn:
            other_defs += 1
        if not (isinstance(n, ast.Name) and n.id == name):
            continue
        if not isinstance(n.ctx, ast.Load):
            uses.append({'kind': 'other', 'line': n.lineno, 'why': 'rebinds the name'})
            continue
        call = parents.get(n)
        if scope_rebinds(n):
            uses.append({'kind': 'other', 'line': n.lineno, 'why': 'a local name hides the function here'})
            continue
        if not (isinstance(call, ast.Call) and call.func is n and len(call.args) == 1 and not call.keywords and not isinstance(call.args[0], ast.Starred)):
            uses.append({'kind': 'other', 'line': n.lineno, 'why': 'not a one-argument call'})
            continue
        gp = parents.get(call)
        if isinstance(gp, ast.Compare) and len(gp.ops) == 1 and isinstance(gp.ops[0], (ast.Eq, ast.NotEq)):
            other = gp.comparators[0] if gp.left is call else gp.left
            uses.append({'kind': 'compare', 'line': gp.lineno, 'endLine': gp.end_lineno, 'span': span(at, gp),
                         'arg': span(at, call.args[0]), 'other': span(at, other), 'negate': isinstance(gp.ops[0], ast.NotEq)})
        elif (isinstance(gp, (ast.Assign, ast.AnnAssign, ast.Return)) and gp.value is call) or isinstance(gp, ast.keyword) \
                or (isinstance(gp, ast.Dict) and call in gp.values):
            uses.append({'kind': 'store', 'line': call.lineno})
        else:
            uses.append({'kind': 'other', 'line': call.lineno, 'why': 'used in a way that is neither storing a new hash nor comparing one'})
    taken = []
    for n in ast.walk(tree):
        nm = n.name if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) else (n.id if isinstance(n, ast.Name) else None)
        if nm in ('verify_password', 'password_needs_rehash') and nm not in taken:
            taken.append(nm)
    insert_line = 0
    for i, st in enumerate(tree.body):
        if i == 0 and isinstance(st, ast.Expr) and isinstance(getattr(st, 'value', None), ast.Constant) and isinstance(st.value.value, str):
            insert_line = st.end_lineno
            continue
        if isinstance(st, (ast.Import, ast.ImportFrom)):
            insert_line = st.end_lineno
            continue
        break
    return {'ok': True, 'shape': {
        'name': name, 'param': param, 'algo': algo, 'encodeArg': bool(data.args),
        'defLine': fn.lineno, 'endLine': fn.end_lineno, 'indent': fn.col_offset,
        'otherDefinitions': other_defs, 'uses': uses, 'namesTaken': taken,
        'modules': {m: module_name_for(tree, binds, m) for m in ('hashlib', 'os', 'hmac')},
        'importInsertAfterLine': insert_line,
    }}


def stmt_dumps(tree, lines):
    out = []
    for n in ast.walk(tree):
        if isinstance(n, ast.stmt):
            if any(n.lineno <= ln <= n.end_lineno for ln in lines):
                continue
            out.append(ast.dump(n, include_attributes=False))
    return out


def check(req):
    before, after = req['before'], req['after']
    target = req.get('target')
    try:
        tb = ast.parse(before)
    except SyntaxError as e:
        return {'ok': False, 'error': 'original does not parse: %s' % e.msg}
    kw = {}
    if target and tuple(target) >= (3, 4) and tuple(target) <= sys.version_info[:2]:
        kw['feature_version'] = tuple(target)
    try:
        ta = ast.parse(after, **kw)
        compile(after, '<patched>', 'exec', dont_inherit=True, flags=ast.PyCF_ONLY_AST)
    except SyntaxError as e:
        return {'ok': False, 'error': 'patched file does not parse under Python %s: %s (line %s)' % (
            '.'.join(map(str, kw.get('feature_version', sys.version_info[:2]))), e.msg, e.lineno)}
    lines_before = req.get('linesBefore') or req.get('lines') or []
    lines_after = req.get('linesAfter') or req.get('lines') or []
    b = stmt_dumps(tb, lines_before)
    a = stmt_dumps(ta, lines_after)
    rest = list(a)
    missing = []
    for d in b:
        if d in rest:
            rest.remove(d)
        else:
            missing.append(d[:160])
    added = [d[:160] for d in rest]
    return {'ok': True, 'grammar': '.'.join(map(str, kw.get('feature_version', sys.version_info[:2]))),
            'grammarFromProject': 'feature_version' in kw, 'missing': missing, 'added': added}


def main():
    req = json.loads(sys.stdin.read())
    mode = req.get('mode')
    if mode == 'facts':
        out = facts(req)
    elif mode == 'password':
        out = password(req)
    elif mode == 'check':
        out = check(req)
    else:
        out = {'ok': False, 'error': 'unknown mode'}
    sys.stdout.write(json.dumps(out))


if __name__ == '__main__':
    main()
