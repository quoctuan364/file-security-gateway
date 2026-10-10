.PHONY: help install test test-cov lint format security-scan run docker-build up down clean

PYTHON ?= python
VENV_BIN ?= .venv/bin
ifeq ($(OS),Windows_NT)
	VENV_BIN := .venv/Scripts
endif

help: ## Display available make commands
	@echo "File Security Gateway - Developer Commands"
	@echo "------------------------------------------"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-18s %s\n", $$1, $$2}'

install: ## Create virtual environment and install dependencies
	$(PYTHON) -m venv .venv
	$(VENV_BIN)/pip install --upgrade pip
	$(VENV_BIN)/pip install -e ".[dev]"

test: ## Run unit, integration, and security test suites
	$(VENV_BIN)/pytest -v

test-cov: ## Run test suite with strict coverage analysis (>85%)
	$(VENV_BIN)/pytest --cov=app --cov-report=term-missing

lint: ## Run Ruff linter and formatting checks
	$(VENV_BIN)/ruff check .
	$(VENV_BIN)/ruff format --check .

format: ## Automatically format code using Ruff
	$(VENV_BIN)/ruff check --fix .
	$(VENV_BIN)/ruff format .

security-scan: ## Run Bandit security static analysis
	$(VENV_BIN)/bandit -r app -ll -c pyproject.toml

run: ## Run local development server
	$(VENV_BIN)/uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload

docker-build: ## Build hardened Docker container image
	docker build -t file-security-gateway:1.0.0 .

up: ## Start complete stack with Docker Compose (API + ClamAV)
	docker compose up -d

down: ## Stop Docker Compose services
	docker compose down

clean: ## Clean ephemeral files, caches, and temp directories
	rm -rf .pytest_cache .ruff_cache htmlcov .coverage coverage.xml
	find . -type d -name "__pycache__" -exec rm -rf {} +
