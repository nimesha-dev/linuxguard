.PHONY: help setup lint format test check run-server stop-server run-agent load-rules db-upgrade vm-sync vm-build alerts stats demo

help:  ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

setup:  ## Create the virtual environment and install dev tools
	python3 -m venv .venv
	.venv/bin/pip install --upgrade pip
	.venv/bin/pip install -r requirements-dev.txt

lint:  ## Check code style and common security mistakes
	ruff check .
	ruff format --check .

format:  ## Auto-format the code
	ruff check --fix .
	ruff format .

test:  ## Run the automated tests
	pytest

check: lint test  ## Run everything CI runs

run-server:  ## Start API, database and dashboard (needs .env with API_TOKEN)
	docker compose up --build

stop-server:  ## Stop the server containers
	docker compose down

run-agent:  ## Build and run the eBPF agent loader (root + libbpf required, see docs/process-monitoring.md)
	$(MAKE) -C agent
	@echo "Run as root from the repo root: sudo ./agent/loader/linuxguard-loader"
	@echo "Or start the full pipeline:       python -m agent.collector.collector"

load-rules:  ## Validate the YAML detection rules (Phase 6)
	python3 -m server.detection --validate-only

db-upgrade:  ## Apply database migrations to DATABASE_URL (Phase 7)
	python3 -m alembic -c alembic.ini upgrade head

vm-sync:  ## Pull latest main inside the Multipass VM
	multipass exec linuxguard-vm -- bash -lc 'cd ~/linuxguard && git pull --ff-only'

vm-build:  ## Build the eBPF programs and C loader inside the VM
	multipass exec linuxguard-vm -- bash -lc 'cd ~/linuxguard && make -C agent'

alerts:  ## List alerts from the running API (needs .env with API_TOKEN)
	@TOKEN=$$(grep '^API_TOKEN=' .env | cut -d= -f2); \
	curl -sS -H "Authorization: Bearer $$TOKEN" http://localhost:8000/alerts | head -c 4000; echo

stats:  ## Show event/alert statistics from the running API (needs .env)
	@TOKEN=$$(grep '^API_TOKEN=' .env | cut -d= -f2); \
	curl -sS -H "Authorization: Bearer $$TOKEN" http://localhost:8000/statistics; echo

demo:  ## Print the demo walkthrough commands (server, collector, S1, alert, dashboard)
	@echo "1. make run-server                 # API :8000, dashboard :8501"
	@echo "2. start the collector (README 'Usage' block, or docs/running-the-agent.md)"
	@echo "3. multipass exec linuxguard-vm -- bash -lc 'bash ~/linuxguard/lab/s1_tmp_exec.sh'"
	@echo "4. make alerts                     # expect LG-xxxxxx, rule R1, severity medium"
	@echo "5. open http://localhost:8501      # Overview + Alerts + Investigation pages"
	@echo "6. multipass exec linuxguard-vm -- bash -lc 'kill \$$(cat /tmp/collector.pid)'"
