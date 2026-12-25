.PHONY: help setup lint format test check run-server stop-server run-agent load-rules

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

run-server:  ## Start API, database and dashboard (needs Phase 7)
	@test -f docker-compose.yml || (echo "docker-compose.yml is created in Phase 7."; exit 1)
	docker compose up --build

stop-server:  ## Stop the server containers
	docker compose down

run-agent:  ## Build and run the eBPF agent loader (root + libbpf required, see docs/process-monitoring.md)
	$(MAKE) -C agent
	@echo "Run as root from the repo root: sudo ./agent/loader/linuxguard-loader"
	@echo "Or start the full pipeline:       python -m agent.collector.collector"

load-rules:  ## Validate the YAML detection rules (needs Phase 6)
	@echo "The rule loader is created in Phase 6."
