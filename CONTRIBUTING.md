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
`make` lists the commands; they find or start a Postgres and make their own
databases:

```bash
make check        # build, vet, gofmt, race and the repository checks
make test         # unit tests against a freshly migrated database
make test-iga     # tests/integration, split across parallel databases
make test-all     # everything the pipeline runs
```

**Where tests run:** only in the Jenkins pipeline (root `Jenkinsfile`), on every
push or merge to `authsec-staging`, before anything is pushed or deployed. A
failure deploys nothing; production stays on the last good image. GitHub runs
no checks. Add a test when it guards something real (tenant isolation, auth, a
past bug); not for constants, wording or mocks.

## Pull Request Process

1. Fork the repository and create a feature branch from `authsec-staging`.
2. Make your changes in focused, well-described commits.
3. Run the tests your change touches (above).
4. Open a PR against `authsec-staging` with a clear description of the change. `authsec-staging` accepts changes only through pull requests; a merge deploys to production through Jenkins, which runs every suite first.
5. At least one maintainer approval is required before merging.

## Reporting Issues

Use GitHub Issues. Include:
- Steps to reproduce
- Expected vs. actual behaviour
- Go version, OS, and relevant environment details

## Code of Conduct

This project follows the [Contributor Covenant Code of Conduct](CODE_OF_CONDUCT.md).
