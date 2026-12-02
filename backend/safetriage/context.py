"""Evidence extraction: turn (source file, alert line) into a compact evidence bundle.

The bundle is what a human triager looks at: the sink line, the enclosing function,
a backward data-flow slice of the variables used at the sink (intra-procedural),
validation guards (`if x not in ALLOWED: abort()`), module-level constants those
guards rely on, and helper functions called along the way.
"""
from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field

MAX_FUNC_LINES = 80
MAX_HELPER_LINES = 25
WINDOW = 5


@dataclass
class Evidence:
    sink: str
    sink_line: int
    function_name: str | None
    function_start: int
    function_lines: list[str]
    trace: list[tuple[int, str]] = field(default_factory=list)
    guards: list[tuple[int, str]] = field(default_factory=list)
    constants: list[tuple[int, str]] = field(default_factory=list)
    helpers: list[str] = field(default_factory=list)
    decorators: list[str] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    parse_ok: bool = True

    def to_dict(self) -> dict:
        d = asdict(self)
        d["trace"] = [list(t) for t in self.trace]
        d["guards"] = [list(t) for t in self.guards]
        d["constants"] = [list(t) for t in self.constants]
        return d


def strip_line_comment(line: str) -> str:
    """Remove a trailing `# comment` from one line, respecting string literals."""
    quote: str | None = None
    i = 0
    n = len(line)
    while i < n:
        c = line[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if line.startswith(quote, i):
                i += len(quote)
                quote = None
                continue
        else:
            if c == "#":
                return line[:i].rstrip()
            if line.startswith('"""', i) or line.startswith("'''", i):
                quote = line[i:i + 3]
                i += 3
                continue
            if c in "\"'":
                quote = c
        i += 1
    return line


def _names(node: ast.AST | None) -> set[str]:
    if node is None:
        return set()
    out = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            out.add(n.id)
        elif isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name):
            out.add(n.value.id)
    return out


def _target_names(node: ast.AST) -> set[str]:
    out = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            out.add(n.id)
    return out


def _header_nodes(stmt: ast.stmt) -> list[ast.AST]:
    """Expressions evaluated *at* a compound statement's header line."""
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        return [i.context_expr for i in stmt.items]
    if isinstance(stmt, (ast.For, ast.AsyncFor)):
        return [stmt.iter]
    if isinstance(stmt, (ast.If, ast.While)):
        return [stmt.test]
    if isinstance(stmt, ast.Try):
        return []
    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return []
    return [stmt]


def _innermost_stmt(root: ast.AST, line: int) -> ast.stmt | None:
    best: ast.stmt | None = None
    for n in ast.walk(root):
        if isinstance(n, ast.stmt) and not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            end = getattr(n, "end_lineno", n.lineno) or n.lineno
            if n.lineno <= line <= end:
                if best is None or (end - n.lineno) <= ((best.end_lineno or best.lineno) - best.lineno):
                    best = n
    return best


def _line(lines: list[str], no: int) -> str:
    return lines[no - 1].strip() if 0 < no <= len(lines) else ""


def _window_evidence(lines: list[str], line: int, parse_ok: bool) -> Evidence:
    start = max(1, line - WINDOW)
    end = min(len(lines), line + WINDOW)
    return Evidence(
        sink=_line(lines, line), sink_line=line, function_name=None, function_start=start,
        function_lines=lines[start - 1:end], parse_ok=parse_ok,
    )


def build_evidence(source: str, line: int) -> Evidence:
    lines = source.splitlines()
    if not lines:
        return Evidence(sink="", sink_line=line, function_name=None, function_start=1, function_lines=[], parse_ok=False)
    line = max(1, min(line, len(lines)))
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return _window_evidence(lines, line, parse_ok=False)

    imports = [_line(lines, n.lineno) for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))][:30]
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    enclosing: ast.FunctionDef | ast.AsyncFunctionDef | None = None
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.setdefault(n.name, n)
            end = n.end_lineno or n.lineno
            if n.lineno <= line <= end and (enclosing is None or n.lineno >= enclosing.lineno):
                enclosing = n

    module_assigns: dict[str, tuple[int, str]] = {}
    for n in tree.body:
        if isinstance(n, (ast.Assign, ast.AnnAssign)):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            for t in targets:
                for name in _target_names(t):
                    module_assigns.setdefault(name, (n.lineno, _line(lines, n.lineno)[:200]))

    scope: ast.AST = enclosing if enclosing is not None else tree
    stmt = _innermost_stmt(scope, line)
    tracked: set[str] = set()
    if stmt is not None:
        for h in _header_nodes(stmt):
            tracked |= _names(h)

    trace: dict[int, str] = {}
    guards: dict[int, str] = {}
    called: set[str] = set()

    if enclosing is not None:
        start = min([d.lineno for d in enclosing.decorator_list] + [enclosing.lineno])
        end = enclosing.end_lineno or enclosing.lineno
        func_lines = lines[start - 1:end][:MAX_FUNC_LINES]
        decorators = [_line(lines, d.lineno) for d in enclosing.decorator_list]
        params = {a.arg for a in enclosing.args.args + enclosing.args.kwonlyargs + enclosing.args.posonlyargs}

        # (lineno, assigned names, used names) for every assignment-like statement before the sink
        assigns: list[tuple[int, set[str], set[str]]] = []
        for n in ast.walk(enclosing):
            if not hasattr(n, "lineno") or n.lineno >= line:
                continue
            if isinstance(n, ast.Assign):
                tgt = set().union(*[_target_names(t) for t in n.targets])
                assigns.append((n.lineno, tgt, _names(n.value)))
            elif isinstance(n, (ast.AnnAssign, ast.AugAssign)) and n.value is not None:
                assigns.append((n.lineno, _target_names(n.target), _names(n.value) | _target_names(n.target)))
            elif isinstance(n, (ast.For, ast.AsyncFor)):
                assigns.append((n.lineno, _target_names(n.target), _names(n.iter)))
            elif isinstance(n, (ast.With, ast.AsyncWith)):
                for item in n.items:
                    if item.optional_vars is not None:
                        assigns.append((n.lineno, _target_names(item.optional_vars), _names(item.context_expr)))
            elif isinstance(n, ast.NamedExpr):
                assigns.append((n.lineno, _target_names(n.target), _names(n.value)))
        assigns.sort(key=lambda a: a[0], reverse=True)

        changed = True
        while changed:
            changed = False
            for lineno, tgt, used in assigns:
                if tgt & tracked and lineno not in trace:
                    trace[lineno] = _line(lines, lineno)
                    new = used - tracked
                    if new:
                        tracked |= new
                    changed = True
        if tracked & params:
            trace[enclosing.lineno] = _line(lines, enclosing.lineno)

        for n in ast.walk(enclosing):
            if isinstance(n, (ast.If, ast.While, ast.Assert)) and n.lineno < line and _names(n.test) & tracked:
                guards[n.lineno] = _line(lines, n.lineno)
                body = getattr(n, "body", None)
                if body:
                    first = body[0]
                    guards[first.lineno] = _line(lines, first.lineno)

        for no in list(trace) + list(guards) + [line]:
            seg_stmt = _innermost_stmt(enclosing, no)
            if seg_stmt is None:
                continue
            for h in _header_nodes(seg_stmt):
                for c in ast.walk(h):
                    if isinstance(c, ast.Call) and isinstance(c.func, ast.Name):
                        called.add(c.func.id)
        fname = enclosing.name
    else:
        start = max(1, line - WINDOW)
        func_lines = lines[start - 1:min(len(lines), line + WINDOW)]
        decorators = []
        fname = None
        # Module-level alert (e.g. a hard-coded secret): show where the assigned names are used.
        assigned: set[str] = set()
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            assigned = set().union(*[_target_names(t) for t in targets])
        for n in ast.walk(tree):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id in assigned and n.lineno != line:
                if len(trace) < 4:
                    trace[n.lineno] = _line(lines, n.lineno)

    constants: dict[int, str] = {}
    for name in tracked | {n for g in guards.values() for n in _names_from_text(g)}:
        if name in module_assigns:
            no, text = module_assigns[name]
            if no != line:
                constants[no] = text

    helpers = []
    for name in sorted(called):
        fn = functions.get(name)
        if fn is None or fn is enclosing:
            continue
        s, e = fn.lineno, fn.end_lineno or fn.lineno
        helpers.append("\n".join(lines[s - 1:e][:MAX_HELPER_LINES]))

    return Evidence(
        sink=_line(lines, line), sink_line=line, function_name=fname, function_start=start,
        function_lines=func_lines,
        trace=sorted(trace.items()), guards=sorted(guards.items()), constants=sorted(constants.items()),
        helpers=helpers[:3], decorators=decorators, imports=imports, parse_ok=True,
    )


def _names_from_text(text: str) -> set[str]:
    try:
        node = ast.parse(text.rstrip(":") if not text.endswith(":") else text + " pass")
    except SyntaxError:
        try:
            node = ast.parse(text.rstrip(":"))
        except SyntaxError:
            return set()
    return _names(node)
