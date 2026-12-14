#!/usr/bin/env python3
# Syntax-tree facts for Python repairs. Standard library only (ast), Python 3.8+.
#
# Reads one JSON request on stdin, writes one JSON answer on stdout. Two modes:
#
#   facts   {mode, source, line}
#           The import bindings of the module (local name -> qualified name), the names each function binds itself, and every
#           call whose span covers `line`, with its resolved qualified name, the exact span of the call, its callee, each positional
#           argument and each keyword (offsets in UTF-16 code units, the unit JavaScript strings index by), whether its value is
#           used, and for a command argument the pieces it is built from (literal text and expressions).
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
        for a in n.args:
            # A command held in a variable, an attribute or a call result is built somewhere else: no pieces for it here.
            whole = isinstance(a, (ast.Constant, ast.JoinedStr, ast.BinOp))
            args.append({'span': span(at, a), 'starred': isinstance(a, ast.Starred), 'pieces': pieces(a, at, source) if whole else None,
                         'isList': isinstance(a, (ast.List, ast.Tuple)),
                         'name': a.id if isinstance(a, ast.Name) else None,
                         'const': a.value if isinstance(a, ast.Constant) and isinstance(a.value, (str, bool, int, float)) else None})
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
            'calls': calls, 'importInsertAfterLine': insert_line,
            'python': '%d.%d' % sys.version_info[:2]}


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
    elif mode == 'check':
        out = check(req)
    else:
        out = {'ok': False, 'error': 'unknown mode'}
    sys.stdout.write(json.dumps(out))


if __name__ == '__main__':
    main()
