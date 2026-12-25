# Central Auth — developer entry points.  `make` lists everything.

SHELL := /bin/bash
.DEFAULT_GOAL := help

COMPOSE      := docker compose -f deploy/compose.yml
COMPOSE_LOCAL := $(COMPOSE) -f deploy/compose.local.yml
COMPOSE_DEV  := $(COMPOSE) -f deploy/compose.dev.yml
SQLC_IMAGE   := sqlc/sqlc:1.32.0

VERSION    ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT     ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_TIME ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

# Dev containers run as you, so files they write stay yours.
export DEV_UID := $(shell id -u)
export DEV_GID := $(shell id -g)
export AUTH_VERSION := $(VERSION)
export AUTH_COMMIT := $(COMMIT)
export AUTH_BUILD_TIME := $(BUILD_TIME)

##@ Setup

.PHONY: help
help: ## Show this help
	@awk 'BEGIN {FS = ":.*##"} /^##@/ {printf "\n\033[1m%s\033[0m\n", substr($$0, 5)} /^[a-zA-Z0-9_-]+:.*##/ {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.PHONY: secrets
secrets: ## Create deploy/secrets/* and deploy/.env (never overwrites)
	@sh deploy/scripts/init-secrets.sh

.PHONY: deps
deps: ## Install frontend dependencies and download Go modules
	cd frontend && npm ci --no-audit --no-fund
	cd backend && go mod download

##@ Development

.PHONY: dev
dev: secrets ## Start the dev stack (hot reload) in the background
	$(COMPOSE_DEV) up -d --build
	@echo
	@echo "  Portal   https://id.localhost"
	@echo "  Console  https://idadmin.localhost"
	@echo "  Mail     https://mail.id.localhost"
	@echo "  Postgres 127.0.0.1:5434  (make psql)"
	@echo
	@echo "  Logs: make logs    Stop: make down"

.PHONY: logs
logs: ## Follow logs (dev stack)
	$(COMPOSE_DEV) logs -f --tail=100

.PHONY: ps
ps: ## Show service status
	$(COMPOSE_DEV) ps

.PHONY: down
down: ## Stop the stack (data volumes are kept)
	$(COMPOSE_DEV) --profile manual down --remove-orphans

.PHONY: psql
psql: ## Open psql in the database container
	$(COMPOSE) exec postgres psql -U centralauth -d centralauth

##@ Production-shaped local run

.PHONY: build
build: ## Build the production image (centralauth:local)
	$(COMPOSE_LOCAL) build migrate

.PHONY: up
up: secrets ## Run the production image locally (migrate job, authd, worker, Mailpit)
	$(COMPOSE_LOCAL) up -d --build
	@echo "  Portal https://id.localhost   Console https://idadmin.localhost"

.PHONY: up-down
up-down: ## Stop the production-shaped stack
	$(COMPOSE_LOCAL) down --remove-orphans

##@ Quality

.PHONY: test
test: ## Unit tests (Go + frontend)
	cd backend && go test ./...
	cd frontend && npm test

.PHONY: test-integration
test-integration: ## Integration tests against real PostgreSQL (needs Docker)
	cd backend && go test -tags=integration -count=1 ./...

.PHONY: lint
lint: ## go vet + gofmt check + ESLint + TypeScript
	cd backend && go vet ./... && test -z "$$(gofmt -l .)" || (gofmt -l . && false)
	cd frontend && npm run lint && npm run typecheck

.PHONY: vuln
vuln: ## Scan Go dependencies for known vulnerabilities
	cd backend && go run golang.org/x/vuln/cmd/govulncheck@latest ./...

.PHONY: check
check: lint test ## Everything CI runs, except integration tests

##@ Code generation

.PHONY: gen
gen: gen-sql gen-api ## Regenerate sqlc, OpenAPI server and TS client

.PHONY: gen-sql
gen-sql: ## sqlc: db/queries/*.sql -> internal/store/dbgen
	docker run --rm -u $(DEV_UID):$(DEV_GID) -v "$(CURDIR)/backend":/src -w /src $(SQLC_IMAGE) generate

.PHONY: gen-api
gen-api: ## OpenAPI: api/*.yaml -> Go strict server + TypeScript types
	cd backend && go generate ./internal/api/...
	cd frontend && npm run gen:api

##@ Database

.PHONY: migrate-status
migrate-status: ## Show migration status (dev stack)
	$(COMPOSE_DEV) exec authd go run ./cmd/authctl migrate status

##@ Local binary

.PHONY: web-embed
web-embed: ## Build the SPAs and copy them into the Go embed dirs
	cd frontend && npm run build
	rm -rf backend/internal/web/portal/dist/* backend/internal/web/console/dist/*
	cp -r frontend/apps/portal/dist/. backend/internal/web/portal/dist/
	cp -r frontend/apps/console/dist/. backend/internal/web/console/dist/

.PHONY: bin
bin: ## Build authd/authctl into backend/bin (embeds whatever web-embed produced)
	cd backend && CGO_ENABLED=0 go build -trimpath \
	  -ldflags "-s -w -X centralauth/internal/version.Version=$(VERSION) -X centralauth/internal/version.Commit=$(COMMIT) -X centralauth/internal/version.BuildTime=$(BUILD_TIME)" \
	  -o bin/ ./cmd/authd ./cmd/authctl

##@ Smoke tests

CHROME ?= google-chrome
SMOKE_URLS ?= https://id.localhost/login https://id.localhost/consent https://id.localhost/logout https://id.localhost/logged-out https://id.localhost/error https://id.localhost/register https://id.localhost/forgot-password https://id.localhost/reset-password https://id.localhost/verify-email https://id.localhost/account https://id.localhost/no-such-page https://idadmin.localhost/ https://idadmin.localhost/users

.PHONY: e2e
e2e: ## Playwright end-to-end tests against the running stack (dev or up)
	cd frontend && npm run e2e

.PHONY: e2e-up
e2e-up: ## Playwright end-to-end tests against `make up` (the production image)
	cd frontend && E2E_AUTHCTL="docker compose -f ../deploy/compose.yml -f ../deploy/compose.local.yml exec -T authd /usr/local/bin/authctl" npm run e2e

.PHONY: smoke
smoke: ## CSP + render smoke test against the running `make up` stack (needs Chrome)
	@dir=$$(mktemp -d); \
	$(CHROME) --headless=new --disable-gpu --ignore-certificate-errors --remote-debugging-port=9333 --user-data-dir=$$dir about:blank >/dev/null 2>&1 & pid=$$!; \
	sleep 3; node scripts/csp-smoke.mjs 9333 $(SMOKE_URLS); rc=$$?; kill $$pid; wait $$pid 2>/dev/null; rm -rf $$dir; exit $$rc
