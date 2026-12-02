"""A small AST-based SAST scanner bundled with SafeTriage.

It deliberately behaves like a typical pattern-based SAST tool: it flags dangerous
sinks whenever their argument is not a literal, *without* reasoning about
sanitisation. That makes it noisy (many false positives) - which is exactly the
noise the triage model learns to filter. It also means SafeTriage works even if
Bandit or Semgrep are not installed.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

from .base import Finding, iter_python_files, rel_posix
from .rules_map import category_cwe

SQL_METHODS = {"execute", "executemany", "executescript", "raw", "extra"}
SHELL_FUNCS = {"os.system", "os.popen", "commands.getoutput", "subprocess.getoutput", "subprocess.getstatusoutput"}
PATH_FUNCS = {"open", "io.open", "send_file", "flask.send_file", "send_from_directory", "os.remove",
              "os.unlink", "shutil.rmtree", "FileResponse", "codecs.open"}
DESER_FUNCS = {"pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "marshal.loads",
               "marshal.load", "dill.loads", "dill.load", "shelve.open", "jsonpickle.decode"}
RANDOM_FUNCS = {"random", "randint", "choice", "choices", "randrange", "getrandbits", "sample",
                "shuffle", "uniform"}
HTTP_VERBS = {"get", "post", "put", "delete", "head", "patch", "request", "options"}
SECRET_NAME = re.compile(r"(?i)(pass(wd|word)?|pwd|secret|token|api_?key|private_?key|credential)")

RULES = {
    "ST-SQLI": ("sqli", "HIGH", "SQL statement built from a dynamic string"),
    "ST-CMDI": ("cmdi", "HIGH", "Shell command executed with a non-literal argument or shell=True"),
    "ST-PATH": ("path_traversal", "MEDIUM", "File-system access with a non-literal path"),
    "ST-EVAL": ("code_injection", "HIGH", "eval/exec on a non-literal expression"),
    "ST-DESER": ("deserialization", "HIGH", "Deserialisation of potentially untrusted data"),
    "ST-HASH": ("weak_hash", "MEDIUM", "Weak hash function (MD5/SHA1)"),
    "ST-RAND": ("weak_random", "LOW", "Non-cryptographic random generator"),
    "ST-SECRET": ("hardcoded_secret", "MEDIUM", "Possible hard-coded secret"),
    "ST-SSRF": ("ssrf", "MEDIUM", "Outbound request to a non-literal URL"),
    "ST-XSS": ("xss", "MEDIUM", "Markup marked safe / template rendered from a non-literal string"),
}


def _dotted(node: ast.AST) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        parts.append(_dotted(node.func) + "()")
    else:
        parts.append("?")
    return ".".join(reversed(parts))


def _is_const_str(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes))


def _is_dynamic_str(node: ast.AST | None) -> bool:
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _is_const_str(node.left) or _is_const_str(node.right) or _is_dynamic_str(node.left) \
            or _is_dynamic_str(node.right)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return _is_const_str(node.func.value)
    return False


class _Visitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.hits: list[tuple[str, int, int]] = []
        self.dynamic_vars: set[str] = set()

    def _hit(self, rule: str, node: ast.AST) -> None:
        line = getattr(node, "lineno", 1)
        self.hits.append((rule, line, getattr(node, "end_lineno", line) or line))

    # -- assignments ---------------------------------------------------------
    def visit_Assign(self, node: ast.Assign) -> None:
        if _is_dynamic_str(node.value):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self.dynamic_vars.add(t.id)
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str) and node.value.value:
            for t in node.targets:
                name = t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else ""
                if name and SECRET_NAME.search(name):
                    self._hit("ST-SECRET", node)
                    break
        self.generic_visit(node)

    # -- calls ---------------------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        name = _dotted(node.func)
        last = name.rsplit(".", 1)[-1]
        arg0 = node.args[0] if node.args else None
        kw = {k.arg: k.value for k in node.keywords if k.arg}

        if last in SQL_METHODS and isinstance(node.func, ast.Attribute) and arg0 is not None:
            if _is_dynamic_str(arg0) or (isinstance(arg0, ast.Name) and arg0.id in self.dynamic_vars):
                self._hit("ST-SQLI", node)

        if name in SHELL_FUNCS and arg0 is not None and not _is_const_str(arg0):
            self._hit("ST-CMDI", node)
        elif name.startswith("subprocess.") and isinstance(kw.get("shell"), ast.Constant) and kw["shell"].value is True:
            self._hit("ST-CMDI", node)

        if (name in PATH_FUNCS or last in {"send_file", "FileResponse"}) and arg0 is not None and not _is_const_str(arg0):
            self._hit("ST-PATH", node)

        if name in {"eval", "exec"} and arg0 is not None and not _is_const_str(arg0):
            self._hit("ST-EVAL", node)

        if name in DESER_FUNCS:
            self._hit("ST-DESER", node)
        elif name == "yaml.load":
            loader = kw.get("Loader") or (node.args[1] if len(node.args) > 1 else None)
            if loader is None or "SafeLoader" not in _dotted(loader):
                self._hit("ST-DESER", node)

        if name in {"hashlib.md5", "hashlib.sha1"}:
            self._hit("ST-HASH", node)
        elif name == "hashlib.new" and _is_const_str(arg0) and str(arg0.value).lower() in {"md5", "sha1"}:  # type: ignore[union-attr]
            self._hit("ST-HASH", node)

        if name.startswith("random.") and last in RANDOM_FUNCS:
            self._hit("ST-RAND", node)

        root = name.split(".", 1)[0]
        if root in {"requests", "httpx"} and last in HTTP_VERBS:
            url = node.args[1] if last == "request" and len(node.args) > 1 else arg0
            url = url if url is not None else kw.get("url")
            if url is not None and not _is_const_str(url):
                self._hit("ST-SSRF", node)
        elif last == "urlopen" and arg0 is not None and not _is_const_str(arg0):
            self._hit("ST-SSRF", node)

        if last in {"Markup", "mark_safe", "render_template_string"} and arg0 is not None and not _is_const_str(arg0):
            self._hit("ST-XSS", node)

        self.generic_visit(node)


def scan_source(source: str) -> list[tuple[str, int, int]]:
    """Return (rule_id, line, end_line) hits for one Python source string."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    v = _Visitor()
    v.visit(tree)
    seen: set[tuple[str, int]] = set()
    out = []
    for rule, line, end in v.hits:
        if (rule, line) in seen:
            continue
        seen.add((rule, line))
        out.append((rule, line, end))
    return out


def run(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for path in iter_python_files(root):
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for rule, line, end in scan_source(source):
            category, severity, message = RULES[rule]
            findings.append(Finding(
                tool="builtin", rule_id=rule, message=message, file=rel_posix(path, root),
                line=line, end_line=end, severity=severity, confidence="MEDIUM",
                cwe=category_cwe(category), category=category,
            ))
    return findings


def available() -> bool:
    return True
