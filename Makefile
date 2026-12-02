# SafeTriage - common tasks. Requires Docker with the Compose plugin.
# Windows without `make`: run the docker compose commands shown in README.md.

COMPOSE ?= docker compose
DIR ?= ./backend/examples/demo_app
ALPHA ?= 0.05
FORMAT ?= table
TEACHER_MODEL ?= qwen2.5-coder:7b
LIMIT ?= 400

.DEFAULT_GOAL := help
.PHONY: help up down build logs ps test retrain info scan sarif eval-owasp distill transformer shell clean

help: ## show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

up: ## build and start db + API + dashboard (first start trains the model, ~1-3 min)
	$(COMPOSE) up -d --build
	@echo ""
	@echo "  Dashboard : http://localhost:3000"
	@echo "  API docs  : http://localhost:8000/docs"
	@echo "  Training progress: make logs"

down: ## stop all containers (data is kept)
	$(COMPOSE) down

build: ## rebuild images without starting
	$(COMPOSE) build

logs: ## follow backend + frontend logs
	$(COMPOSE) logs -f backend frontend

ps: ## show container status
	$(COMPOSE) ps

test: ## run the backend test suite inside the container
	$(COMPOSE) run --rm --no-deps backend python -m pytest -q tests

retrain: ## regenerate the synthetic benchmark and retrain, then reload the API
	$(COMPOSE) run --rm --no-deps backend python -m safetriage train --force
	$(COMPOSE) restart backend

info: ## print the model card summary (metrics per alpha, ablations, validity)
	$(COMPOSE) run --rm --no-deps backend python -m safetriage info

scan: ## triage a local folder from the CLI: make scan DIR=./my/project ALPHA=0.02
	$(COMPOSE) run --rm --no-deps -v "$(abspath $(DIR)):/scan:ro" backend \
		python -m safetriage scan /scan --alpha $(ALPHA) --format $(FORMAT)

sarif: ## write SARIF for a local folder: make sarif DIR=./my/project  (-> safetriage.sarif)
	$(COMPOSE) run --rm --no-deps -v "$(abspath $(DIR)):/scan:ro" -v "$(CURDIR):/out" backend \
		python -m safetriage scan /scan --alpha $(ALPHA) --format sarif --out /out/safetriage.sarif

eval-owasp: ## evaluate on OWASP Benchmark for Python: make eval-owasp BENCH=../BenchmarkPython
	@test -n "$(BENCH)" || (echo "set BENCH=/path/to/BenchmarkPython clone" && exit 1)
	$(COMPOSE) run --rm --no-deps -v "$(abspath $(BENCH)):/bench:ro" backend sh -c \
		'python -m safetriage eval-benchmark --src /bench --gt "$$(ls /bench/expectedresults-*.csv | head -1)"'

distill: ## label train alerts with a local LLM (Ollama) and retrain the student on them
	$(COMPOSE) --profile teacher up -d ollama
	$(COMPOSE) exec ollama ollama pull $(TEACHER_MODEL)
	$(COMPOSE) exec backend python ml/teacher_label.py --artifacts /data/artifacts \
		--base-url http://ollama:11434/v1 --model $(TEACHER_MODEL) --limit $(LIMIT)
	$(COMPOSE) exec backend python -m safetriage train --teacher-labels /data/artifacts/teacher_labels.jsonl
	$(COMPOSE) restart backend

transformer: ## fine-tune a CodeBERT student (needs INSTALL_ML_EXTRAS=true build; GPU recommended)
	$(COMPOSE) exec backend python ml/train_transformer.py --artifacts /data/artifacts --epochs 3
	@echo "Set MODEL_BACKEND=transformer in .env and run: make up"

shell: ## open a shell in the backend container
	$(COMPOSE) exec backend sh

clean: ## stop and DELETE all data (database, model, corpus)
	$(COMPOSE) down -v
