.PHONY: help setup run test lint-rules docker docker-run clean

PY ?= python3
PORT ?= 8787
RULES ?= rules

help:
	@echo "make setup       create .venv and install dependencies"
	@echo "make run         start the web interface on :$(PORT)"
	@echo "make test        run the unit tests"
	@echo "make lint-rules  check the rules in ./$(RULES) and exit non-zero on errors"
	@echo "make docker      build the container image"
	@echo "make docker-run  start via docker compose"

setup:
	@$(PY) -m venv .venv || { echo "On Debian and Ubuntu, first: sudo apt install python3-venv"; exit 1; }
	.venv/bin/pip install --upgrade pip
	.venv/bin/pip install -r requirements.txt pytest httpx
	.venv/bin/pip install -e .
	@echo "Done. Activate with: source .venv/bin/activate"

run:
	$(PY) -m sigmaforge.cli serve --port $(PORT)

test:
	$(PY) -m pytest tests -q

lint-rules:
	$(PY) -m sigmaforge.cli lint $(RULES) --fail-on error

docker:
	docker build -t sigmaforge:4.0.0rc10 .

docker-run:
	docker compose up -d --build
	@echo "SigmaForge is on http://127.0.0.1:$(PORT)"

clean:
	rm -rf .venv __pycache__ */__pycache__ .pytest_cache *.egg-info
