SHELL := /bin/bash
COMPOSE := docker compose

.PHONY: help up down build ps logs test backend-test frontend-test lint demo

help:
	@echo "make up            Build and start the whole stack (detached)"
	@echo "make down          Stop the stack"
	@echo "make ps            Show service health"
	@echo "make logs          Tail logs from all services"
	@echo "make test          Run backend + frontend tests"
	@echo "make backend-test  Run backend pytest in the api container"
	@echo "make frontend-test Run frontend vitest"
	@echo "make lint          Run backend ruff/mypy and frontend eslint/typecheck"
	@echo "make demo          Seed and run the offline demo (Phase 8)"

up:
	$(COMPOSE) up --build -d

down:
	$(COMPOSE) down

build:
	$(COMPOSE) build

ps:
	$(COMPOSE) ps

logs:
	$(COMPOSE) logs -f

backend-test:
	$(COMPOSE) run --rm --no-deps api pytest

frontend-test:
	cd frontend && npm test -- --run

test: backend-test frontend-test

lint:
	$(COMPOSE) run --rm --no-deps api sh -c "ruff check . && ruff format --check . && mypy app"
	cd frontend && npm run lint && npm run typecheck

demo:
	@echo "The offline demo is implemented in Phase 8 (see TASKS.md)."
	@exit 1
