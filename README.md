# SafeTriage

**Risk-bounded triage of static-analysis (SAST) security alerts.**
SafeTriage runs Bandit, Semgrep and a built-in scanner over Python code. An NLP model reads each alert's code evidence and scores how likely it is to be a false positive. A *conformal risk control* threshold then hides false positives while bounding the **expected share of real vulnerabilities hidden at α** (you choose α, e.g. 5%).

Everything runs locally and offline in Docker: FastAPI + PostgreSQL + Next.js. No code leaves your machine.

| | |
|---|---|
| **Course** | Natural Language Processing (NLP) |
| **Instructor** | Shahzeb Khan |
| **Team** | Atta Ur Rehman (22P-9236) · Asim Shakeel (22P-9229) |
| **Institution** | FAST-NUCES, Peshawar Campus · December 2026 |

Project documents in `docs/`: `project-report.html`, `research-documentation.html`, `proposal.html` (research proposal) and `presentation-script.html`. Open them in a browser; use Print → Save as PDF for PDFs.

```
            ┌──────────── Next.js dashboard (:3000) ────────────┐
            │  new scan · findings · feedback · model card       │
            └──────────────┬─────────────────────────────────────┘
                           │ /api/* (runtime proxy)
            ┌──────────────▼─────────────────────────────────────┐
            │ FastAPI (:8000)                                     │
            │  1 scan      Bandit + Semgrep (bundled rules) + AST │
            │  2 evidence  sink · data-flow slice · guards ·      │
            │              constants · helpers (Python ast)       │
            │  3 score     TF-IDF(code tokens + char n-grams)     │
            │              → logistic regression = P(false pos.)  │
            │  4 calibrate conformal risk control → λ̂(α)          │
            │  5 report    keep / review / suppress · SARIF       │
            └──────────────┬─────────────────────────────────────┘
                           │ SQLAlchemy
                    PostgreSQL 16 (scans, findings, feedback, calibrations)
```

---

## Quick start

Requirements: Docker Desktop (or Docker Engine) with Compose v2. About 3 GB of disk.

```bash
unzip safetriage.zip && cd safetriage
cp .env.example .env          # optional, defaults work
docker compose up -d --build  # or: make up
```

* Dashboard: **http://localhost:3000**
* API docs (Swagger): **http://localhost:8000/docs**

On **first start** the backend generates a labelled synthetic benchmark (~2,200 Python files), scans it with all scanners, and trains and calibrates the model. This takes **about 1–3 minutes**. A blue banner in the dashboard shows progress, and `docker compose logs -f backend` shows the details. The model is stored in a Docker volume, so later starts are instant.

Then click **Run demo scan** on the dashboard. It scans a bundled Flask app with 6 real vulnerabilities and 6 false-positive traps.

### Without `make` (Windows)

| Task | Command |
|---|---|
| start | `docker compose up -d --build` |
| logs | `docker compose logs -f backend frontend` |
| tests | `docker compose run --rm --no-deps backend python -m pytest -q tests` |
| model summary | `docker compose run --rm --no-deps backend python -m safetriage info` |
| scan a folder | `docker compose run --rm --no-deps -v "C:\path\to\code:/scan:ro" backend python -m safetriage scan /scan --alpha 0.05` |
| stop | `docker compose down` |
| delete all data | `docker compose down -v` |

### `make` targets

```
make up          build and start everything
make logs        follow logs
make test        run the backend test suite in the container
make info        print model metrics (per-alpha table, ablations, validity)
make scan DIR=./some/project ALPHA=0.02      CLI triage of a local folder
make sarif DIR=./some/project                write safetriage.sarif
make retrain     regenerate synthetic data, retrain, reload API
make eval-owasp BENCH=../BenchmarkPython     evaluate on OWASP Benchmark for Python
make distill     LLM-teacher labels via Ollama, then retrain (optional)
make transformer fine-tune a CodeBERT student (optional, GPU recommended)
make clean       stop and delete all data
```

---

## Vulnerability types covered

The model triages alerts in these 10 categories. Any other alert is marked **Unmodeled** and always kept.

| # | Type | CWE | Typical Python example |
|---|---|---|---|
| 1 | SQL injection | CWE-89 | `cur.execute(f"SELECT ... WHERE name = '{name}'")` |
| 2 | OS command injection | CWE-78 | `os.system("ping " + host)`, `subprocess.run(..., shell=True)` |
| 3 | Path traversal | CWE-22 | `open(os.path.join(BASE_DIR, filename))` with a user-supplied name |
| 4 | Code injection (eval/exec) | CWE-95 | `eval(user_input)` |
| 5 | Unsafe deserialisation | CWE-502 | `pickle.loads(data)`, `yaml.load(...)` without `SafeLoader` |
| 6 | Weak hash used for security | CWE-328 | `hashlib.md5(password.encode())` |
| 7 | Insecure randomness | CWE-330 | `random.choice(...)` for a reset token or OTP |
| 8 | Hard-coded secret | CWE-798 | `API_KEY = "sk_live_..."` |
| 9 | Server-side request forgery | CWE-918 | `requests.get(url_from_user)` |
| 10 | Cross-site scripting | CWE-79 | `Markup("<p>" + name + "</p>")` without escaping |

---

## Using it

**Dashboard → New scan.** Paste code, upload `.py` files or a `.zip`, give a public `https://` git URL, or pick the demo. Then choose the risk budget α.

Each finding gets a verdict:

| Verdict | Meaning |
|---|---|
| **Keep** | likely a real vulnerability, shown to developers |
| **Review** | uncertain: between the looser review threshold and the suppression threshold |
| **Suppressed** | predicted false positive with score ≥ λ̂(α). Hidden but never deleted |
| **Unmodeled** | the rule's category is not covered by the model, so it is always kept |

Open a finding to see:
* the enclosing function, with the alert line, the data-flow slice and any validation guards highlighted;
* the lines that pushed the score towards "false positive" (+) or "real vulnerability" (−);
* module constants (allow-lists, mappings) and the helper functions used.

**Feedback and recalibration.** Mark findings as *Real vulnerability* or *False positive*, then click **Recalibrate**. If a repository has at least ⌈1/α − 1⌉ labelled real vulnerabilities (19 at α = 0.05), its threshold is computed from local labels only. Otherwise local labels are pooled with the global calibration set. Every verdict for that repository is then updated.

**SARIF.** *Download SARIF* (or `make sarif`) exports all alerts. Suppressed ones carry a SARIF `suppressions` entry with the score and α, so tools that read SARIF (GitHub code scanning, IDEs) can show or hide them.

### Reading a scan result

| Part of the scan page | Meaning |
|---|---|
| Header: `194 files · 6.2 s · scanners: bandit, builtin` | Files scanned, time taken, and which scanners actually ran |
| **Alerts** | Total alerts from all scanners |
| **Keep** | Shown to developers: likely real, or unmodeled |
| **Review** | Uncertain: score between the review and suppression thresholds |
| **Suppressed** | Score ≥ the suppression threshold. Hidden, never deleted |
| **Risk budget α** | The chosen α, the suppression threshold P(FP) ≥ λ̂, where the threshold came from (`global` or `repo:...`), and n<sub>TP</sub>, the number of real vulnerabilities it was calibrated on |
| **Unmodeled** chip / badge | Rule outside the 10 categories above. It is never scored (`no score`) and always kept |
| Finding card: `Other · bandit/B104` | Category, then tool and rule ID |
| Finding card: `repo/backend/run.py:17` | File and line of the alert |
| Code view | Enclosing function: **red** = alert line, **blue** = data-flow slice, **green** = validation guard, **+ / −** = lines pushing towards false positive / real vulnerability |
| Right panel | Scanner message, severity and confidence, CWE, the model's P(false positive), enclosing function |
| **Your verdict** | Label the finding as a real vulnerability or a false positive; these labels feed **Recalibrate** |

How to read the counts:

* `Keep` minus `Unmodeled` is the number of modeled alerts the model kept as likely real.
* Modeled alerts = `Alerts − Unmodeled` = `Keep − Unmodeled` + `Review` + `Suppressed`.
* On a real codebase, check the **Suppressed** list before trusting it. The model is trained on synthetic data, and a new codebase is exactly the case where the threshold may not transfer. Label a sample (both real and false) and click **Recalibrate**. With at least ⌈1/α − 1⌉ labelled real vulnerabilities (19 at α = 0.05), the repository's own labels are used alone; with fewer, they are pooled with the global calibration set.

**CLI for CI pipelines.**

```bash
docker compose run --rm --no-deps -v "$PWD:/scan:ro" backend \
  python -m safetriage scan /scan --alpha 0.02 --format table --fail-on-keep
```

`--fail-on-keep` exits with code 1 when any alert is kept, which makes it usable as a CI gate.

---

## How it works

1. **Scanners** (`backend/safetriage/scanners/`). Bandit, Semgrep OSS with bundled offline rules (`rules/python-security.yml`), and a built-in AST scanner. All three are pattern-based and flag a sink whether or not the input was sanitised. That noise is what the model learns to filter. Rule IDs are mapped to 10 categories: SQLi, command injection, path traversal, eval injection, deserialisation, weak hash, weak randomness, hard-coded secrets, SSRF and XSS.
2. **Evidence extraction** (`context.py`). For each alert, Python's `ast` builds what a human triager looks at: the enclosing function, a backward data-flow slice of the variables used at the sink, `if` guards on those variables (e.g. `if x not in ALLOWED: abort()`), the module constants they reference, and helper functions called on the way. **Comments are stripped**, so `# safe` can't steer the model.
3. **Scoring** (`features.py`, `model.py`). A code-aware tokenizer splits `snake_case` and `camelCase` identifiers. Word 1–2-gram TF-IDF over the full evidence is combined with character 3–5-gram TF-IDF over the data-flow essentials, and a class-balanced logistic regression outputs P(false positive). Explanations score each evidence line in isolation.
4. **Conformal risk control** (`conformal.py`). On a held-out calibration set of *real* vulnerabilities, choose λ̂ = inf{λ : n/(n+1)·R̂(λ) + 1/(n+1) ≤ α}, where R̂(λ) is the share of calibration real vulnerabilities with score ≥ λ. If calibration and new real vulnerabilities are exchangeable, then E[share of real vulnerabilities suppressed] ≤ α (Angelopoulos et al., *Conformal Risk Control*, ICLR 2024). λ̂ is then raised as far as possible without losing any calibration false positive. This keeps the guarantee, because a higher threshold never hides more.
5. **Training data** (`datagen.py`). *SafeTriage-Synth* follows the OWASP Benchmark design. Each generated file is a Flask, Django or FastAPI handler with one sink, and it is either a real vulnerability or a false-positive trap (cast to int, allow-list, `shlex.quote`, `basename` / `realpath` check, escaping, HMAC verified, non-security hashing, and so on). It also contains hard cases: sanitising the *wrong* variable, scheme-only URL checks, HMAC computed but not enforced, and misleading comments in both classes. Ground truth is known by construction (`expectedresults.csv`).

### What the model card reports (Model page or `make info`)

| Experiment | Question |
|---|---|
| per-α table | false positives removed vs real vulnerabilities hidden on the test split |
| A0 / B1 / A3 / A5 / A6 ablations | raw scanner vs severity heuristic vs line-only vs uncalibrated vs SafeTriage, all calibrated the same way |
| validity (100 resplits) | does the *mean* hidden share stay ≤ α? |
| framework hold-out | does the bound transfer to an unseen framework, and how many local labels restore it? |
| template hold-out | does the model generalise to sanitisation patterns it never saw? |
| comment robustness | can an injected `# safe` comment flip a verdict? |

Smoke test in a plain Python environment (built-in scanner only; the Docker build adds Bandit and Semgrep, so its numbers differ):

```
alpha  threshold  FP-removed  TP-suppressed
0.05   0.378      1.000       0.005
validity: mean TP-suppressed at alpha=0.05 over 100 resplits = 0.0093
template hold-out AUC ≈ 0.41–0.51   <- does NOT generalise to unseen patterns
framework hold-out @ alpha=0.05: 10–30% real hidden without recalibration, 1.5–2.3% with 100 local labels
```

**Read these honestly.** Within the synthetic distribution the task is easy (AUC ≈ 1.0) and the bound holds. When the code changes (new framework, new sanitisation patterns), the global threshold can break the budget, and the n-gram student doesn't generalise to unseen patterns. Both are the open research questions of this project (RQ1–RQ3 in `docs/proposal.html`). Per-repository recalibration, LLM distillation and the transformer student are the tools for them. Don't rely on synthetic metrics for real code. Evaluate on OWASP Benchmark for Python or on your own labelled alerts.

### Evaluating on OWASP Benchmark for Python

```bash
git clone https://github.com/OWASP-Benchmark/BenchmarkPython ../BenchmarkPython
make eval-owasp BENCH=../BenchmarkPython
```

This reports FP removed and TP suppressed per α, first with the global calibration and then with a 50/50 in-benchmark recalibration. Benchmark categories without a SafeTriage mapping are listed and skipped (`OWASP_MAP` in `scanners/rules_map.py`).

### Optional research extensions

* **Distillation from a local LLM.** Run `make distill`. It starts Ollama, pulls `qwen2.5-coder:7b` (change it with `TEACHER_MODEL=`), labels train-split alerts with an untrusted-comments prompt, and retrains the student on the teacher labels. Calibration still uses ground truth, so teacher mistakes reduce FP removal but can't break the bound. The model card reports teacher agreement.
* **Transformer student.** Build with `INSTALL_ML_EXTRAS=true` (in `.env`) and run `make transformer`. This fine-tunes `microsoft/codebert-base` on the same split and writes its own calibration. Serve it with `MODEL_BACKEND=transformer`. This path is optional; it hasn't been run as part of this build, so treat it as experimental.

---

## Configuration (`.env`)

| Variable | Default | Notes |
|---|---|---|
| `SCANNERS` | `bandit,semgrep,builtin` | used for both training and inference. Retrain after changing |
| `DEFAULT_ALPHA` | `0.05` | CLI default |
| `SYNTH_PER_TEMPLATE` | `12` | synthetic corpus size |
| `MODEL_BACKEND` | `tfidf` | or `transformer` |
| `INSTALL_SEMGREP` | `true` | set to `false` on platforms where the Semgrep wheel fails |
| `INSTALL_ML_EXTRAS` | `false` | torch + transformers (~2 GB) |
| `MAX_UPLOAD_MB` | `25` | upload limit |
| `SEMGREP_CONFIG` | bundled rules | e.g. `p/python` for registry rules (needs internet). Retrain after changing |
| `BACKEND_PORT` / `FRONTEND_PORT` | `8000` / `3000` | host ports |

## API (selected)

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | service and model status |
| GET | `/api/model` | model card (metrics, ablations, calibration summary) |
| POST | `/api/model/thresholds` | `{alpha}` → thresholds for any α |
| POST | `/api/model/retrain` | retrain in the background |
| POST | `/api/scans` | multipart: `source` = paste/upload/git/demo, `alpha`, `repo_name`, `code` / `files` / `git_url` |
| GET | `/api/scans`, `/api/scans/{id}` | list and detail with findings |
| GET | `/api/scans/{id}/sarif` | SARIF 2.1.0 export |
| POST | `/api/findings/{id}/feedback` | `{label: "tp"\|"fp", note}` |
| POST | `/api/repos/{id}/recalibrate` | `{alpha}` → per-repository thresholds |

## Project structure

```
backend/
  safetriage/            core library + CLI (python -m safetriage)
    scanners/            bandit, semgrep, builtin AST scanner, rule→category maps
    rules/               bundled Semgrep rules
    context.py           evidence extraction (slice, guards, constants, helpers)
    features.py          text views + code tokenizer
    model.py             TF-IDF + logistic regression student (+ optional transformer loader)
    conformal.py         conformal risk control, thresholds, evaluation
    datagen.py           SafeTriage-Synth benchmark generator
    training.py          dataset, training, all experiments, model card
    pipeline.py          inference
    sarif.py, utils.py   SARIF export; safe zip extraction, git clone
  app/                   FastAPI app, SQLAlchemy models, routes, background scans
  ml/                    teacher_label.py (Ollama), train_transformer.py (CodeBERT)
  examples/demo_app/     intentionally vulnerable demo
  tests/                 core, end-to-end and API tests
frontend/                Next.js 15 (App Router, TypeScript), no UI framework
docs/                    project report, research documentation, proposal, presentation script
docker-compose.yml, Makefile, .env.example
```

## Security notes

* Uploaded code is **never executed**. It is parsed (`ast`) and scanned only.
* Zip uploads are extracted with zip-slip, symlink and size protection. Only `.py` files are kept. Git clones are shallow, `https://` only, with prompts disabled.
* The containers run as non-root users. Suppression is a view filter, never a deletion. Every verdict stores its score, α and thresholds.
* There's no authentication. It's built for local or single-team use. Put it behind your own auth or VPN before exposing it.

## Troubleshooting

* **The dashboard says "Waiting for the API service".** The backend is starting or training. Check with `docker compose logs -f backend`.
* **Semgrep is missing from "scanners"** on the scan page (for example `scanners: bandit, builtin`). Its install failed during the build, and SafeTriage continued with Bandit and the built-in scanner. This is safe: the model is trained with whichever scanners are available, so training and scanning stay consistent. To check, run `docker compose exec backend /opt/semgrep/bin/semgrep --version`. To try again, run `docker compose build --no-cache backend`, then `make retrain` so the model is retrained with Semgrep included. To skip Semgrep on purpose, set `INSTALL_SEMGREP=false`.
* **Ports are already in use.** Change `BACKEND_PORT` or `FRONTEND_PORT` in `.env`.
* **You want to start over.** Run `make clean` (or `docker compose down -v`), then `make up`.

## Limitations

* Python only. 10 vulnerability categories. Intra-procedural data-flow slice plus same-file helpers only.
* The bundled training data is synthetic. The guarantee is an *expected* rate under exchangeability, and it weakens under distribution shift, which is measured and reported rather than hidden.
* Recalibration from developer feedback assumes the labelled alerts are representative. Label a random sample where you can.

## Research foundations

What the code actually uses from the foundational papers:

* **Transformer** (Vaswani 2017) and **BERT** (Devlin 2018): the optional CodeBERT student (`ml/train_transformer.py`), a pretrained Transformer encoder fine-tuned with a classification head and trained by **backpropagation** (Rumelhart 1986).
* **GPT** (Radford 2018): the optional generative LLM teacher used for distillation (`make distill`).
* **Perceptron** (Rosenblatt 1958), in a limited sense: the default student is logistic regression, a single sigmoid unit. It is trained with a convex solver, not backpropagation.

The default student uses TF-IDF n-grams, not learned word embeddings (word2vec). Line-level explanations score each evidence line on its own with the linear model; they don't use attention. Attention, LSTM/RNN/GRU, Mixture-of-Experts, Mamba, ResNet, CNN and Seq2Seq are discussed in the proposal but are not part of this implementation.

Modern work the implementation builds on: conformal risk control (Angelopoulos et al. 2024), LLM-based SAST false-positive filtering (ZeroFalse 2025, LLM4FPM 2024, IRIS ICLR 2025, Sifting the Noise 2026), and distillation for static-analysis triage (IntelliSA 2026). See `docs/proposal.html` for the full proposal and references.

License: MIT.
# SafeTriage
