# Contributing to AuthSec

Thank you for your interest in contributing to AuthSec! This guide explains how to get started.

## Development Setup

1. **Prerequisites**: Go 1.25+, PostgreSQL 15+
2. Clone the repository:
   ```bash
   git clone https://github.com/authsec-ai/authsec.git
   cd authsec
   ```
3. Install dependencies:
   ```bash
   go mod download
   ```
4. Copy and configure environment variables (see `README.md` for the full list).
5. Run the service:
   ```bash
   go run ./cmd/main.go
   ```

## Architecture

authsec serves many workspaces from one PostgreSQL database. Workspace rows are scoped by `workspace_id`; there are no per-workspace databases. Sign-up creates a workspace; a second sign-up with the same e-mail or workspace domain gets HTTP 409.

## Code Style

- Run `go vet ./...` before committing.
- Run `golangci-lint run` if installed (see `.golangci.yml` for enabled linters).
- Follow standard Go conventions: <https://go.dev/doc/effective_go>.
- Keep functions short and focused. Prefer returning errors over panicking.
- No comments unless the WHY is non-obvious. Never comment what the code does.
- All controllers use `config.DB` (master DB) directly — no dynamic tenant DB switching.

## Testing

Tests live under `tests/` and in `_test.go` files beside the code they test.

```bash
# Unit tests — no DB required, fast
go test -short ./tests/unit/

# Unit tests with race detector
go test -short -race ./tests/unit/

# All packages (DB-backed tests skip when no Postgres listens on :5432)
make test

# Integration flows — testcontainers starts its own Postgres (Docker required)
make test-integration

# DSN-gated integration suite — needs a database migrated with migrations/master
IGA_TEST_DSN=postgres://user:pass@localhost:5432/authsec?sslmode=disable go test ./tests/integration/...
```

**In CI (GitHub Actions):**
- Go CI runs on every PR: `go build ./...`, `go test ./...` against a migrated Postgres, the tenant-scoping and IGA isolation checks, the integration flows and the DB-gated suites.
- PR Checks runs `go vet`, the unit tests and the migration hygiene checks; the Merge Gate job requires them.
- Integration tests run when the PR has the `run-integration` label — a Postgres container is spun up automatically.

## Pull Request Process

1. Fork the repository and create a feature branch from `authsec-staging`.
2. Make your changes in focused, well-described commits.
3. Ensure all unit tests pass and `go vet` is clean.
4. Open a PR against `authsec-staging` with a clear description of the change. `authsec-staging` accepts changes only through pull requests with green Go CI and Merge Gate checks. A merge deploys to production (Jenkins, root `Jenkinsfile`, `DEPLOY_BRANCH`).
5. Add the `run-integration` label if your change touches DB logic, migrations, or auth flows.
6. At least one maintainer approval is required before merging.

## Reporting Issues

Use GitHub Issues. Include:
- Steps to reproduce
- Expected vs. actual behaviour
- Go version, OS, and relevant environment details

## Code of Conduct

This project follows the [Contributor Covenant Code of Conduct](CODE_OF_CONDUCT.md).
