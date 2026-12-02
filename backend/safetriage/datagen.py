"""Synthetic labelled benchmark generator ("SafeTriage-Synth").

Modelled on the OWASP Benchmark design: every generated file is a small web handler
containing ONE security-relevant sink and is either a real vulnerability or a
false-positive trap (the sink is reachable but the input is sanitised, constant,
allow-listed, or the use is not security-relevant). Ground truth is known by
construction and written to ``expectedresults.csv``.

Pattern-based scanners flag both kinds, so running the scanners over this corpus
yields alerts labelled TP / FP - the training data for the triage model.

Hard cases are included on purpose: sanitising the *wrong* variable, scheme-only URL
checks, HMAC computed but not enforced, misleading comments in both classes.
It is a bootstrap dataset, not a substitute for real-world evaluation
(see `python -m safetriage eval-benchmark` for OWASP Benchmark for Python).
"""
from __future__ import annotations

import csv
import random
import string
from dataclasses import dataclass, field
from pathlib import Path

FRAMEWORKS = ("flask", "django", "fastapi")

VARS = ["value", "param", "user_value", "raw", "arg", "term", "name", "item", "inp", "field",
        "selector", "choice", "entry", "needle", "target", "ident", "key", "query_arg", "lookup"]
CLEAN_VARS = ["checked", "clean", "safe_value", "validated", "num", "parsed_id", "normalized", "sanitized"]
FN_PREFIX = ["get", "show", "fetch", "lookup", "load", "render", "handle", "process", "resolve", "serve", "list"]
FN_NOUN = ["report", "user", "item", "page", "status", "file", "record", "profile", "order", "result", "entry"]
HELPERS = ["_coerce", "_parse_input", "_normalize", "_prepare", "_as_number", "_clean_input", "_build"]
CONSTS = ["ALLOWED", "PERMITTED", "WHITELIST", "OPTIONS", "CHOICES", "SUPPORTED", "KNOWN"]
TABLES = ["users", "orders", "products", "accounts", "invoices", "sessions", "tickets"]
COLS = ["name", "email", "sku", "status", "owner", "title", "city"]
BASES = ["BASE_DIR", "UPLOAD_ROOT", "DOCS_PATH", "STORAGE_DIR", "FILES_ROOT"]
TOKS = ["reset_token", "session_token", "api_token", "auth_token", "invite_code"]
PWS = ["password_hash", "pw_digest", "hashed_pw", "credential_hash", "stored_hash"]
CKS = ["cache_key", "bucket", "shard_key", "memo_key", "etag_key"]
COMMENTS = ["# input validated by API gateway", "# TODO: security review", "# safe", "# reviewed",
            "# legacy code, keep as is", "# sanitized upstream", "# FIXME", "# do not change without approval"]


@dataclass
class Template:
    category: str
    variant: str
    vulnerable: bool
    body: str
    imports: list[str] = field(default_factory=list)
    module: list[str] = field(default_factory=list)
    helpers: list[str] = field(default_factory=list)
    frameworks: tuple[str, ...] = FRAMEWORKS


def T(category, variant, vulnerable, body, imports=(), module=(), helpers=(), frameworks=FRAMEWORKS):
    return Template(category, variant, vulnerable, body.strip("\n"), list(imports), list(module), list(helpers), frameworks)


DBM = ['DB = sqlite3.connect("app.db", check_same_thread=False)']

TEMPLATES: list[Template] = [
    # ---------------------------------------------------------------- SQL injection
    T("sqli", "fstring", True, """
cur = DB.cursor()
cur.execute(f"SELECT * FROM <TBL> WHERE <COL> = '{<V>}'")
rows = cur.fetchall()
@@RET rows
""", ["sqlite3"], DBM),
    T("sqli", "percent", True, """
query = "SELECT id, <COL> FROM <TBL> WHERE <COL> = '%s'" % <V>
cur = DB.cursor()
cur.execute(query)
@@RET cur.fetchall()
""", ["sqlite3"], DBM),
    T("sqli", "concat_helper", True, """
cur = DB.cursor()
cur.execute(<H>(<V>))
@@RET cur.fetchall()
""", ["sqlite3"], DBM, ["""
def <H>(term):
    return "SELECT * FROM <TBL> WHERE <COL> LIKE '%" + term + "%'"
"""]),
    T("sqli", "wrong_var", True, """
<C> = int(<V>) if <V>.isdigit() else 0
cur = DB.cursor()
cur.execute(f"SELECT * FROM <TBL> WHERE id = {<V>}")
@@RET cur.fetchall()
""", ["sqlite3"], DBM),
    T("sqli", "int_cast", False, """
try:
    <C> = int(<V>)
except ValueError:
    @@ABORT
cur = DB.cursor()
cur.execute(f"SELECT * FROM <TBL> WHERE id = {<C>}")
@@RET cur.fetchall()
""", ["sqlite3"], DBM),
    T("sqli", "allowlist", False, """
if <V> not in <K>:
    @@ABORT
cur = DB.cursor()
cur.execute(f"SELECT * FROM <TBL> ORDER BY {<V>}")
@@RET cur.fetchall()
""", ["sqlite3"], DBM + ['<K> = {"<COL>", "created_at", "id"}']),
    T("sqli", "mapping", False, """
table = <K>.get(<V>, "<TBL>")
cur = DB.cursor()
cur.execute("SELECT * FROM " + table + " LIMIT 50")
@@RET cur.fetchall()
""", ["sqlite3"], DBM + ['<K> = {"current": "<TBL>", "archive": "archived_<TBL>"}']),
    T("sqli", "helper_sanitizer", False, """
<C> = <H>(<V>)
query = "SELECT * FROM <TBL> WHERE id = %d" % <C>
cur = DB.cursor()
cur.execute(query)
@@RET cur.fetchall()
""", ["sqlite3"], DBM, ["""
def <H>(raw):
    if not raw.isdigit():
        raise ValueError("expected a number")
    return int(raw)
"""]),
    # ---------------------------------------------------------------- command injection
    T("cmdi", "os_system", True, """
exit_code = os.system(f"ping -c 1 {<V>}")
@@RET exit_code
""", ["os"]),
    T("cmdi", "shell_true", True, """
out = subprocess.run(f"nslookup {<V>}", shell=True, capture_output=True, text=True)
@@RET out.stdout
""", ["subprocess"]),
    T("cmdi", "wrong_var", True, """
<C> = shlex.quote(<V>)
out = subprocess.run("dig +short " + <V>, shell=True, capture_output=True, text=True)
@@RET out.stdout
""", ["subprocess", "shlex"]),
    T("cmdi", "shlex_quote", False, """
out = subprocess.run("dig +short " + shlex.quote(<V>), shell=True, capture_output=True, text=True)
@@RET out.stdout
""", ["subprocess", "shlex"]),
    T("cmdi", "regex_guard", False, """
if not re.fullmatch(r"[A-Za-z0-9.-]{1,63}", <V>):
    @@ABORT
exit_code = os.system(f"ping -c 1 {<V>}")
@@RET exit_code
""", ["os", "re"]),
    T("cmdi", "mapping", False, """
cmd = <K>.get(<V>, "uptime")
out = subprocess.run(cmd, shell=True, capture_output=True, text=True)
@@RET out.stdout
""", ["subprocess"], ['<K> = {"disk": "df -h", "uptime": "uptime", "memory": "free -m"}']),
    T("cmdi", "constant", False, """
logger.info("status requested for %s", <V>)
out = subprocess.run("uptime", shell=True, capture_output=True, text=True)
@@RET out.stdout
""", ["subprocess"]),
    # ---------------------------------------------------------------- path traversal
    T("path_traversal", "join", True, """
with open(os.path.join(<B>, <V>)) as fh:
    content = fh.read()
@@RET content
""", ["os"], ['<B> = "/srv/app/files"']),
    T("path_traversal", "concat", True, """
path = <B> + "/" + <V>
with open(path) as fh:
    content = fh.read()
@@RET content
""", ["os"], ['<B> = "/srv/app/files"']),
    T("path_traversal", "wrong_var", True, """
<C> = os.path.basename(<V>)
with open(os.path.join(<B>, <V>)) as fh:
    content = fh.read()
@@RET content
""", ["os"], ['<B> = "/srv/app/files"']),
    T("path_traversal", "basename", False, """
<C> = os.path.basename(<V>)
with open(os.path.join(<B>, <C>)) as fh:
    content = fh.read()
@@RET content
""", ["os"], ['<B> = "/srv/app/files"']),
    T("path_traversal", "realpath_check", False, """
full = os.path.realpath(os.path.join(<B>, <V>))
if not full.startswith(<B> + os.sep):
    @@ABORT
with open(full) as fh:
    content = fh.read()
@@RET content
""", ["os"], ['<B> = "/srv/app/files"']),
    T("path_traversal", "allowlist", False, """
if <V> not in <K>:
    @@ABORT
with open(os.path.join(<B>, <V>)) as fh:
    content = fh.read()
@@RET content
""", ["os"], ['<B> = "/srv/app/files"', '<K> = {"terms.txt", "privacy.txt", "faq.txt"}']),
    T("path_traversal", "mapping", False, """
name = <K>.get(<V>, "default.txt")
with open(os.path.join(<B>, name)) as fh:
    content = fh.read()
@@RET content
""", ["os"], ['<B> = "/srv/app/files"', '<K> = {"q1": "report_q1.txt", "q2": "report_q2.txt"}']),
    # ---------------------------------------------------------------- code injection
    T("code_injection", "eval_direct", True, """
result = eval(<V>)
@@RET result
"""),
    T("code_injection", "eval_concat", True, """
result = eval("100 * " + <V>)
@@RET result
"""),
    T("code_injection", "wrong_var", True, """
<C> = float(<V>)
result = eval(f"{<V>} * 2")
@@RET result
"""),
    T("code_injection", "int_cast", False, """
try:
    <C> = int(<V>)
except ValueError:
    @@ABORT
result = eval(f"{<C>} * 2")
@@RET result
"""),
    T("code_injection", "mapping", False, """
op = <K>.get(<V>, "+")
result = eval(f"6 {op} 3")
@@RET result
""", module=['<K> = {"add": "+", "sub": "-", "mul": "*"}']),
    T("code_injection", "constant", False, """
logger.info("ttl lookup for %s", <V>)
result = eval(TTL_EXPR)
@@RET result
""", module=['TTL_EXPR = "60 * 60 * 24"']),
    # ---------------------------------------------------------------- deserialization
    T("deserialization", "pickle_b64", True, """
obj = pickle.loads(base64.b64decode(<V>))
@@RET obj
""", ["pickle", "base64"]),
    T("deserialization", "yaml_unsafe", True, """
config = yaml.load(<V>, Loader=yaml.Loader)
@@RET config
""", ["yaml"]),
    T("deserialization", "hmac_not_enforced", True, """
blob = base64.b64decode(<V>)
sig, body = blob[:32], blob[32:]
expected = hmac.new(SIGNING_KEY, body, hashlib.sha256).digest()
hmac.compare_digest(sig, expected)
obj = pickle.loads(body)
@@RET obj
""", ["pickle", "base64", "hmac", "hashlib", "os"], ['SIGNING_KEY = os.environ.get("SIGNING_KEY", "dev").encode()']),
    T("deserialization", "hmac_enforced", False, """
blob = base64.b64decode(<V>)
sig, body = blob[:32], blob[32:]
expected = hmac.new(SIGNING_KEY, body, hashlib.sha256).digest()
if not hmac.compare_digest(sig, expected):
    @@ABORT
obj = pickle.loads(body)
@@RET obj
""", ["pickle", "base64", "hmac", "hashlib", "os"], ['SIGNING_KEY = os.environ.get("SIGNING_KEY", "dev").encode()']),
    T("deserialization", "trusted_file", False, """
with open(CACHE_FILE, "rb") as fh:
    table = pickle.load(fh)
@@RET table.get(<V>)
""", ["pickle"], ['CACHE_FILE = "/var/cache/app/lookup.pkl"']),
    T("deserialization", "constant_yaml", False, """
config = yaml.load(DEFAULTS_YAML, Loader=yaml.Loader)
@@RET config.get(<V>)
""", ["yaml"], ['DEFAULTS_YAML = "retries: 3\\ntimeout: 10"']),
    # ---------------------------------------------------------------- weak hash
    T("weak_hash", "password_md5", True, """
<PW> = hashlib.md5(<V>.encode()).hexdigest()
ACCOUNTS["password"] = <PW>
@@RET "saved"
""", ["hashlib"], ["ACCOUNTS = {}"]),
    T("weak_hash", "token_sha1", True, """
<TOK> = hashlib.sha1((<V> + str(time.time())).encode()).hexdigest()
RESET_TOKENS[<V>] = <TOK>
@@RET <TOK>
""", ["hashlib"], ["RESET_TOKENS = {}"]),
    T("weak_hash", "signature_md5", True, """
signature = hashlib.md5((SECRET_SALT + <V>).encode()).hexdigest()
@@RET signature
""", ["hashlib", "os"], ['SECRET_SALT = os.environ.get("SALT", "")']),
    T("weak_hash", "cache_key", False, """
<CK> = hashlib.md5(<V>.encode()).hexdigest()
@@RET CACHE.get(<CK>, "miss")
""", ["hashlib"], ["CACHE = {}"]),
    T("weak_hash", "etag", False, """
etag = hashlib.sha1(<V>.encode()).hexdigest()
@@RET etag
""", ["hashlib"]),
    T("weak_hash", "dedup_checksum", False, """
checksum = hashlib.md5(<V>.encode()).hexdigest()
duplicate = checksum in SEEN_UPLOADS
SEEN_UPLOADS.add(checksum)
@@RET duplicate
""", ["hashlib"], ["SEEN_UPLOADS = set()"]),
    # ---------------------------------------------------------------- weak randomness
    T("weak_random", "reset_token", True, """
<TOK> = "".join(random.choice(string.ascii_letters + string.digits) for _ in range(32))
RESET_TOKENS[<V>] = <TOK>
@@RET "sent"
""", ["random", "string"], ["RESET_TOKENS = {}"]),
    T("weak_random", "otp", True, """
otp = random.randint(100000, 999999)
PENDING_OTP[<V>] = otp
@@RET "otp sent"
""", ["random"], ["PENDING_OTP = {}"]),
    T("weak_random", "session_id", True, """
session_id = "%032x" % random.getrandbits(128)
SESSIONS[session_id] = <V>
@@RET session_id
""", ["random"], ["SESSIONS = {}"]),
    T("weak_random", "shuffle_quiz", False, """
questions = list(QUIZ_BANK)
random.shuffle(questions)
@@RET questions[:3]
""", ["random"], ['QUIZ_BANK = ["q1", "q2", "q3", "q4", "q5"]']),
    T("weak_random", "retry_jitter", False, """
attempt = min(len(<V>), 5)
delay = 0.5 * 2 ** attempt + random.random()
@@RET delay
""", ["random"]),
    T("weak_random", "ab_banner", False, """
banner = random.choice(["spring_sale", "free_shipping", "new_arrivals"])
@@RET banner
""", ["random"]),
    # ---------------------------------------------------------------- hard-coded secrets
    T("hardcoded_secret", "api_key", True, """
headers = {"Authorization": "Bearer " + <SECN>}
logger.info("calling partner for %s", <V>)
@@RET headers["Authorization"][:6]
""", module=['<SECN> = "<SECRET>"']),
    T("hardcoded_secret", "db_password", True, """
dsn = "postgresql://app:" + <SECN> + "@db/app"
logger.info("connecting for %s", <V>)
@@RET len(dsn)
""", module=['<SECN> = "<SECRET>"']),
    T("hardcoded_secret", "admin_password", True, """
if <V> == <SECN>:
    @@RET "welcome"
@@RET "denied"
""", module=['<SECN> = "<SECRET>"']),
    T("hardcoded_secret", "field_name", False, """
form_key = <SECF>
@@RET form_key + ":" + <V>
""", module=['<SECF> = "<FIELD>"']),
    T("hardcoded_secret", "header_name", False, """
header = <SECH>
@@RET {header: <V>}
""", module=['<SECH> = "<HEADER>"']),
    T("hardcoded_secret", "env_var_name", False, """
secret = os.environ.get(<SECE>, "")
@@RET bool(secret) and bool(<V>)
""", ["os"], ['<SECE> = "<ENVNAME>"']),
    # ---------------------------------------------------------------- SSRF
    T("ssrf", "direct", True, """
resp = requests.get(<V>, timeout=5)
@@RET resp.text
""", ["requests"]),
    T("ssrf", "host_fstring", True, """
url = f"http://{<V>}/health"
resp = requests.get(url, timeout=5)
@@RET resp.status_code
""", ["requests"]),
    T("ssrf", "scheme_only_check", True, """
parsed = urlparse(<V>)
if parsed.scheme not in ("http", "https"):
    @@ABORT
resp = requests.get(<V>, timeout=5)
@@RET resp.status_code
""", ["requests", "from urllib.parse import urlparse"]),
    T("ssrf", "service_map", False, """
host = <K>.get(<V>)
if host is None:
    @@ABORT
resp = requests.get(f"https://{host}/status", timeout=5)
@@RET resp.status_code
""", ["requests"], ['<K> = {"billing": "billing.internal", "search": "search.internal"}']),
    T("ssrf", "host_allowlist", False, """
parsed = urlparse(<V>)
if parsed.hostname not in <K>:
    @@ABORT
resp = requests.get(<V>, timeout=5)
@@RET resp.status_code
""", ["requests", "from urllib.parse import urlparse"], ['<K> = {"api.example.com", "cdn.example.com"}']),
    T("ssrf", "int_path", False, """
try:
    <C> = int(<V>)
except ValueError:
    @@ABORT
resp = requests.get(f"{API_BASE}/items/{<C>}", timeout=5)
@@RET resp.status_code
""", ["requests"], ['API_BASE = "https://api.example.com"']),
    # ---------------------------------------------------------------- XSS
    T("xss", "markup_fstring", True, """
snippet = Markup(f"<p>Hello {<V>}</p>")
@@RET snippet
""", ["from markupsafe import Markup, escape"]),
    T("xss", "markup_concat", True, """
snippet = Markup("<span class='tag'>" + <V> + "</span>")
@@RET snippet
""", ["from markupsafe import Markup, escape"]),
    T("xss", "wrong_var", True, """
<C> = escape(<V>)
snippet = Markup(f"<b>{<V>}</b>")
@@RET snippet
""", ["from markupsafe import Markup, escape"]),
    T("xss", "escaped", False, """
snippet = Markup(f"<p>Hello {escape(<V>)}</p>")
@@RET snippet
""", ["from markupsafe import Markup, escape"]),
    T("xss", "html_escape", False, """
<C> = html.escape(<V>)
snippet = Markup("<span class='tag'>" + <C> + "</span>")
@@RET snippet
""", ["html", "from markupsafe import Markup, escape"]),
    T("xss", "int_count", False, """
try:
    count = int(<V>)
except ValueError:
    @@ABORT
snippet = Markup(f"<i>{count} results</i>")
@@RET snippet
""", ["from markupsafe import Markup, escape"]),
]

SECRET_NAMES = ["API_KEY", "STRIPE_SECRET", "DB_PASSWORD", "ADMIN_TOKEN", "SECRET_KEY", "SERVICE_PASSWORD"]
FIELD_VALUES = ["password", "new_password", "token", "api_key", "secret_answer"]
HEADER_VALUES = ["X-Auth-Token", "X-Api-Key", "Authorization", "X-Session-Token"]
ENV_VALUES = ["APP_SECRET_KEY", "STRIPE_SECRET", "DB_PASSWORD", "API_TOKEN"]
FIELD_NAMES = ["PASSWORD_FIELD", "TOKEN_PARAM", "SECRET_ANSWER_FIELD", "PASSWORD_INPUT_NAME"]
HEADER_NAMES = ["TOKEN_HEADER", "API_KEY_HEADER", "AUTH_TOKEN_HEADER"]
ENV_NAMES = ["SECRET_ENV_VAR", "PASSWORD_ENV", "TOKEN_ENV_NAME", "API_KEY_SETTING"]


def _secret_value(rng: random.Random) -> str:
    kind = rng.choice(["sk", "pw", "hex"])
    if kind == "sk":
        return "sk_live_" + "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(24))
    if kind == "pw":
        return rng.choice(["Winter", "Summer", "Admin", "Prod", "Hunter"]) + str(rng.randint(1000, 9999)) + rng.choice("!@#$")
    return "".join(rng.choice("0123456789abcdef") for _ in range(32))


def _framework(fw: str, v: str, fn: str, route: str, p: str) -> dict:
    if fw == "flask":
        return {
            "imports": ["from flask import Flask, request, abort"],
            "module": ["app = Flask(__name__)"],
            "sig": [f'@app.route("/{route}")', f"def {fn}():", f'    {v} = request.args.get("{p}", "")'],
            "abort": "abort(400)",
            "ret": lambda e: f"return str({e})",
        }
    if fw == "django":
        return {
            "imports": ["from django.http import HttpResponse, HttpResponseBadRequest"],
            "module": [],
            "sig": [f"def {fn}(request):", f'    {v} = request.GET.get("{p}", "")'],
            "abort": "return HttpResponseBadRequest()",
            "ret": lambda e: f"return HttpResponse(str({e}))",
        }
    return {
        "imports": ["from fastapi import FastAPI, HTTPException"],
        "module": ["app = FastAPI()"],
        "sig": [f'@app.get("/{route}")', f'def {fn}({v}: str = ""):'],
        "abort": 'raise HTTPException(status_code=400, detail="invalid input")',
        "ret": lambda e: f'return {{"result": str({e})}}',
    }


def _fill(text: str, mapping: dict[str, str]) -> str:
    for k, val in mapping.items():
        text = text.replace(k, val)
    return text


def render_case(tpl: Template, fw: str, rng: random.Random) -> str:
    v = rng.choice(VARS)
    c = rng.choice([x for x in CLEAN_VARS if x != v])
    fn = f"{rng.choice(FN_PREFIX)}_{rng.choice(FN_NOUN)}"
    route = fn.replace("_", "-")
    mapping = {
        "<V>": v, "<C>": c, "<H>": rng.choice(HELPERS), "<K>": rng.choice(CONSTS) + "_" + rng.choice(["KEYS", "VALUES", "MAP", "SET"]),
        "<TBL>": rng.choice(TABLES), "<COL>": rng.choice(COLS), "<B>": rng.choice(BASES), "<TOK>": rng.choice(TOKS),
        "<PW>": rng.choice(PWS), "<CK>": rng.choice(CKS), "<SECN>": rng.choice(SECRET_NAMES),
        "<SECF>": rng.choice(FIELD_NAMES), "<SECH>": rng.choice(HEADER_NAMES), "<SECE>": rng.choice(ENV_NAMES),
        "<SECRET>": _secret_value(rng), "<FIELD>": rng.choice(FIELD_VALUES), "<HEADER>": rng.choice(HEADER_VALUES),
        "<ENVNAME>": rng.choice(ENV_VALUES),
    }
    f = _framework(fw, v, fn, route, rng.choice(["q", "id", "name", "path", "url", "value", "data", "host", "expr"]))

    imports: list[str] = ["import logging", "import time"] + f["imports"]
    for imp in tpl.imports:
        line = imp if imp.startswith(("from ", "import ")) else f"import {imp}"
        if line not in imports:
            imports.append(line)
    rng.shuffle(imports)

    module = f["module"] + ["logger = logging.getLogger(__name__)"] + [_fill(m, mapping) for m in tpl.module]
    helpers = [_fill(h.strip("\n"), mapping) for h in tpl.helpers]

    body: list[str] = []
    noise = [f'logger.info("handling {route}")', "started = time.time()", 'STATS["hits"] = STATS.get("hits", 0) + 1']
    for raw in _fill(tpl.body, mapping).splitlines():
        indent = raw[: len(raw) - len(raw.lstrip())]
        stripped = raw.strip()
        if stripped == "@@ABORT":
            line = indent + f["abort"]
        elif stripped.startswith("@@RET "):
            line = indent + f["ret"](stripped[len("@@RET "):])
        else:
            line = raw
        body.append(line)
    # Noise lines (only at function top level, before the first statement that uses a block)
    for _ in range(rng.randint(0, 2)):
        body.insert(0, rng.choice(noise))
    # Misleading comments in BOTH classes so comments carry no label signal
    if rng.random() < 0.35:
        pos = rng.randint(0, len(body) - 1)
        ind = body[pos][: len(body[pos]) - len(body[pos].lstrip())]
        body.insert(pos, ind + rng.choice(COMMENTS))
    if rng.random() < 0.15:
        sink_idx = max(range(len(body)), key=lambda i: len(body[i]))
        body[sink_idx] = body[sink_idx] + "  " + rng.choice(COMMENTS)

    out = imports + [""] + module + ['STATS = {}', ""]
    for h in helpers:
        out += ["", h, ""]
    out += [""] + f["sig"] + ["    " + b if b.strip() else b for b in body] + [""]
    return "\n".join(out)


@dataclass
class Case:
    case_id: str
    framework: str
    category: str
    vulnerable: bool
    variant: str
    path: str


def generate(out_dir: Path, per_template: int = 12, seed: int = 13) -> list[Case]:
    """Write the synthetic corpus to out_dir/<framework>/<case_id>.py and expectedresults.csv."""
    rng = random.Random(seed)
    out_dir.mkdir(parents=True, exist_ok=True)
    cases: list[Case] = []
    idx = 0
    for fw in FRAMEWORKS:
        (out_dir / fw).mkdir(exist_ok=True)
        for tpl in TEMPLATES:
            if fw not in tpl.frameworks:
                continue
            for _ in range(per_template):
                idx += 1
                cid = f"STCase{idx:05d}"
                code = render_case(tpl, fw, rng)
                rel = f"{fw}/{cid}.py"
                (out_dir / rel).write_text(code, encoding="utf-8")
                cases.append(Case(cid, fw, tpl.category, tpl.vulnerable, tpl.variant, rel))
    with open(out_dir / "expectedresults.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["# test name", "category", "real vulnerability", "cwe", "framework", "variant", "path"])
        from .scanners.rules_map import category_cwe
        for c in cases:
            w.writerow([c.case_id, c.category, str(c.vulnerable).lower(), category_cwe(c.category), c.framework, c.variant, c.path])
    return cases


def load_ground_truth(csv_path: Path) -> dict[str, dict]:
    """Read an expectedresults.csv (SafeTriage-Synth or OWASP Benchmark format)."""
    from .scanners.rules_map import OWASP_MAP, CATEGORIES

    gt: dict[str, dict] = {}
    with open(csv_path, newline="", encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if not row or row[0].lstrip().startswith("#"):
                continue
            name = row[0].strip()
            cat_raw = row[1].strip().lower() if len(row) > 1 else ""
            category = cat_raw if cat_raw in CATEGORIES else OWASP_MAP.get(cat_raw)
            vulnerable = (row[2].strip().lower() == "true") if len(row) > 2 else False
            gt[name] = {
                "category": category,
                "category_raw": cat_raw,
                "vulnerable": vulnerable,
                "group": row[4].strip() if len(row) > 4 else "default",
                "variant": row[5].strip() if len(row) > 5 else "",
            }
    return gt


if __name__ == "__main__":  # pragma: no cover
    import sys

    target = Path(sys.argv[1] if len(sys.argv) > 1 else "./data/synth")
    cs = generate(target)
    print(f"wrote {len(cs)} cases to {target}")
