# Developer entry points; `make` lists them. scripts/dev.sh does the work, finds
# or starts a Postgres, makes the test databases and prints one summary per
# command. The pipeline (Jenkinsfile) runs the same steps before every deploy;
# nothing here is required before a merge.
COMPOSE := docker compose -f deploy/dev/docker-compose.yml
DEV := scripts/dev.sh

.PHONY: help build vet check fmt-check tenant-exempt test test-iga test-integration \
	test-db-suites test-all test-clean dev dev-up dev-down run

help:
	@echo "Run the backend"
	@echo "  make dev              start Postgres, Hydra and Vault (Docker) and run the backend on :7468"
	@echo "  make dev-down         stop them (data kept)"
	@echo "Check and test (any Postgres on 127.0.0.1:5432 is used, else the dev stack's)"
	@echo "  make check            build, vet, gofmt, race and the repository checks, in parallel"
	@echo "  make test             unit tests on a freshly migrated database     RUN=<regex>"
	@echo "  make test-iga         tests/integration across parallel databases   RUN=<regex> SHARDS=<n>"
	@echo "  make test-integration flows, onboarding and flags-off"
	@echo "  make test-db-suites   igagraph, awsschedule, igagovschema and tests/ownership"
	@echo "  make test-all         everything the pipeline runs"
	@echo "  make test-clean       drop this branch's test databases"

build:
	go build ./...

vet:
	go vet ./...

check:
	@$(DEV) check

# gofmt on the Go files this branch changes against authsec-staging.
fmt-check:
	@$(DEV) gofmt

# Every raw query outside the tenant-scoped layer must say why (ADR-0001 §4.3).
tenant-exempt:
	@scripts/check-tenant-exempt.sh

test:
	@$(DEV) test

test-iga:
	@$(DEV) test-iga

test-integration:
	@$(DEV) test-flows

test-db-suites:
	@$(DEV) test-db-suites

test-all:
	@$(DEV) test-all

test-clean:
	@$(DEV) clean

dev:
	@$(DEV) dev

dev-up:
	$(COMPOSE) up -d --wait postgres hydra vault
	$(COMPOSE) up vault-init

dev-down:
	$(COMPOSE) down

run:
	set -a && . deploy/dev/dev.env && set +a && go run ./cmd
