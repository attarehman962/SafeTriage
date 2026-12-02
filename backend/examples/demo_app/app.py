"""Demo Flask app for SafeTriage: a mix of real vulnerabilities and false-positive traps.

DO NOT DEPLOY - intentionally vulnerable code for demonstrating triage.
"""
import hashlib
import logging
import os
import random
import sqlite3
import subprocess
import shlex

from flask import Flask, abort, request
from markupsafe import Markup, escape

app = Flask(__name__)
logger = logging.getLogger(__name__)
DB = sqlite3.connect("demo.db", check_same_thread=False)
REPORTS_DIR = "/srv/demo/reports"
SORT_COLUMNS = {"name", "created_at", "id"}
STRIPE_SECRET = "sk_live_9fQ2xLmP4tRw8ZkB1nVc7HdY"   # real: hard-coded credential
PASSWORD_FIELD = "password"                         # false positive: a form field name
CACHE = {}


@app.route("/users")
def users():
    name = request.args.get("name", "")
    cur = DB.cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  # real SQL injection
    return str(cur.fetchall())


@app.route("/users/sorted")
def users_sorted():
    order = request.args.get("order", "id")
    if order not in SORT_COLUMNS:
        abort(400)
    cur = DB.cursor()
    cur.execute(f"SELECT * FROM users ORDER BY {order}")  # false positive: allow-listed
    return str(cur.fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    out = subprocess.run("ping -c 1 " + host, shell=True, capture_output=True, text=True)  # real
    return out.stdout


@app.route("/lookup")
def lookup():
    host = request.args.get("host", "")
    out = subprocess.run("dig +short " + shlex.quote(host), shell=True, capture_output=True, text=True)
    return out.stdout  # false positive: shlex.quote


@app.route("/report")
def report():
    name = request.args.get("file", "")
    safe = os.path.basename(name)
    with open(os.path.join(REPORTS_DIR, safe)) as fh:  # false positive: basename
        return fh.read()


@app.route("/download")
def download():
    name = request.args.get("file", "")
    with open(os.path.join(REPORTS_DIR, name)) as fh:  # real path traversal
        return fh.read()


@app.route("/avatar-cache")
def avatar_cache():
    email = request.args.get("email", "")
    key = hashlib.md5(email.encode()).hexdigest()  # false positive: cache key
    return CACHE.get(key, "miss")


@app.route("/reset")
def reset():
    user = request.args.get("user", "")
    token = "".join(random.choice("abcdef0123456789") for _ in range(32))  # real: weak token
    logger.info("reset token issued for %s", user)
    return token


@app.route("/greet")
def greet():
    who = request.args.get("who", "")
    return Markup(f"<p>Hello {escape(who)}</p>")  # false positive: escaped


@app.route("/banner")
def banner():
    msg = request.args.get("msg", "")
    return Markup("<div class='banner'>" + msg + "</div>")  # real XSS
