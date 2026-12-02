"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { api } from "@/lib/api";

type Source = "paste" | "upload" | "git" | "demo";

const SAMPLE = `import os
import shlex
import subprocess
from flask import Flask, request, abort

app = Flask(__name__)
ALLOWED_REPORTS = {"daily.txt", "weekly.txt"}


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    return subprocess.run("ping -c 1 " + host, shell=True, capture_output=True, text=True).stdout


@app.route("/lookup")
def lookup():
    host = request.args.get("host", "")
    return subprocess.run("dig +short " + shlex.quote(host), shell=True, capture_output=True, text=True).stdout


@app.route("/report")
def report():
    name = request.args.get("name", "")
    if name not in ALLOWED_REPORTS:
        abort(404)
    with open(os.path.join("/srv/reports", name)) as fh:
        return fh.read()
`;

export default function NewScan() {
  const router = useRouter();
  const [source, setSource] = useState<Source>("paste");
  const [repo, setRepo] = useState("my-project");
  const [alpha, setAlpha] = useState("0.05");
  const [code, setCode] = useState(SAMPLE);
  const [filename, setFilename] = useState("app.py");
  const [files, setFiles] = useState<FileList | null>(null);
  const [gitUrl, setGitUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    const fd = new FormData();
    fd.set("source", source);
    fd.set("repo_name", repo);
    fd.set("alpha", alpha);
    if (source === "paste") {
      fd.set("code", code);
      fd.set("filename", filename);
    } else if (source === "upload") {
      if (!files || files.length === 0) {
        setErr("Choose .py files or a .zip archive first.");
        setBusy(false);
        return;
      }
      Array.from(files).forEach((f) => fd.append("files", f, f.name));
    } else if (source === "git") {
      fd.set("git_url", gitUrl);
    }
    try {
      const { id } = await api.createScan(fd);
      router.push(`/scans/${id}`);
    } catch (e2) {
      setErr((e2 as Error).message);
      setBusy(false);
    }
  };

  const tab = (s: Source, label: string) => (
    <button type="button" className={`tab ${source === s ? "active" : ""}`} onClick={() => setSource(s)}>
      {label}
    </button>
  );

  return (
    <>
      <div className="page-head">
        <div>
          <h1>New scan</h1>
          <p className="muted">Runs Bandit, Semgrep (bundled rules) and the built-in scanner, then triages every alert.</p>
        </div>
      </div>
      {err && <div className="banner error">{err}</div>}
      <form className="panel" onSubmit={submit}>
        <div className="row" style={{ marginBottom: 18, alignItems: "flex-end" }}>
          <label className="field">
            Repository name
            <input type="text" value={repo} onChange={(e) => setRepo(e.target.value)} maxLength={200} />
          </label>
          <label className="field">
            Risk budget α (max expected share of real vulnerabilities hidden)
            <select value={alpha} onChange={(e) => setAlpha(e.target.value)}>
              <option value="0.01">1% — very conservative</option>
              <option value="0.02">2%</option>
              <option value="0.05">5% — default</option>
              <option value="0.1">10%</option>
              <option value="0.2">20% — aggressive</option>
            </select>
          </label>
        </div>

        <div className="tabs">
          {tab("paste", "Paste code")}
          {tab("upload", "Upload files / zip")}
          {tab("git", "Git repository")}
          {tab("demo", "Demo app")}
        </div>

        {source === "paste" && (
          <>
            <label className="field" style={{ marginBottom: 10, maxWidth: 320 }}>
              File name
              <input type="text" value={filename} onChange={(e) => setFilename(e.target.value)} />
            </label>
            <textarea value={code} onChange={(e) => setCode(e.target.value)} spellCheck={false} aria-label="Python code" />
          </>
        )}
        {source === "upload" && (
          <div>
            <input type="file" multiple accept=".py,.zip" onChange={(e) => setFiles(e.target.files)} />
            <p className="note">Only .py files are kept. Zip archives are extracted safely (no path traversal, size-limited).</p>
          </div>
        )}
        {source === "git" && (
          <div>
            <label className="field" style={{ maxWidth: 560 }}>
              Public https:// git URL
              <input type="url" placeholder="https://github.com/owner/repo" value={gitUrl} onChange={(e) => setGitUrl(e.target.value)} />
            </label>
            <p className="note">Shallow clone (depth 1). Requires internet access from the API container.</p>
          </div>
        )}
        {source === "demo" && (
          <p className="muted">
            Scans the bundled intentionally-vulnerable Flask app: 6 real vulnerabilities and 6 false-positive traps
            (allow-lists, <code>shlex.quote</code>, <code>basename</code>, escaping, non-security hashing).
          </p>
        )}

        <div className="row" style={{ marginTop: 18 }}>
          <button className="btn primary" type="submit" disabled={busy}>
            {busy ? "Submitting…" : "Start scan"}
          </button>
        </div>
      </form>
    </>
  );
}
