.PHONY: install dev test lint typecheck scan health clean

# Primary commands
install:
	pip install -e ".[dev]"

dev:
	uvicorn shopguard.main:app --port 8080 --reload

health:
	curl -s http://localhost:8080/health | python -m json.tool

test:
	pytest tests/ -v --tb=short

lint:
	ruff check shopguard/ guardraillab/ tests/

typecheck:
	mypy shopguard/ guardraillab/

# Run the full benchmark scan (requires shopguard running on :8080)
scan:
	python -m guardraillab.cli.main scan --target http://localhost:8080

# Quick smoke test: zero-key offline verification
smoke:
	python -m guardraillab.cli.main scan --demo --smoke

# Frontend Web Dashboard commands
frontend-dev:
	cd frontend && npm run dev

frontend-build:
	cd frontend && npm run build

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true
	rm -rf .mypy_cache .ruff_cache .pytest_cache

.DEFAULT_GOAL := help
help:
	@echo "GuardrailLab - AI Security-versus-Usability Release Workbench"
	@echo ""
	@echo "  make install     Install all dependencies"
	@echo "  make dev         Start the shopguard target app on :8080"
	@echo "  make test        Run test suite"
	@echo "  make lint        Run ruff linter"
	@echo "  make typecheck   Run mypy type checker"
	@echo "  make scan        Run full benchmark scan (requires make dev in another terminal)"
	@echo "  make smoke       Run preflight connectivity smoke test"
	@echo "  make health      Check target app health endpoint"
	@echo "  make clean       Remove Python cache files"
