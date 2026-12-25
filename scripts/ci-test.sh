#!/usr/bin/env bash
# The pipeline's tests: the Dockerfile's test stage runs this, and the
# Jenkinsfile builds that stage beside the image; nothing is pushed or deployed
# unless it passes. It starts a throwaway Postgres inside the build step, then
# runs scripts/dev.sh ci (vet, race, unit tests, flows, schema suites,
# tests/integration). Inside the build step, Go's module and build caches stay
# warm between builds; nothing it starts outlives the step.
set -euo pipefail
cd "$(dirname "$0")/.."

data=$(mktemp -d /tmp/pg.XXXXXX)
chown pgrun "$data"
as_pgrun() { su pgrun -s /bin/sh -c "$1"; }
as_pgrun "initdb -D $data -U postgres --auth=trust -E UTF8 >/dev/null"
# A disposable server: no durability, and a lock table large enough for the
# schema suites rebuilding their schemas at once (the default fits one).
# Its socket goes in the data folder: Alpine's default, /run/postgresql, does
# not exist in a build step.
as_pgrun "pg_ctl -D $data -l $data/server.log -w start -o '-c listen_addresses=127.0.0.1 \
	-c unix_socket_directories=$data \
	-c fsync=off -c synchronous_commit=off -c full_page_writes=off \
	-c max_connections=400 -c max_locks_per_transaction=1024 \
	-c shared_buffers=256MB -c dynamic_shared_memory_type=mmap'" >/dev/null || {
	cat "$data/server.log" >&2
	exit 1
}
trap 'as_pgrun "pg_ctl -D $data -m immediate stop" >/dev/null 2>&1 || true' EXIT

export TEST_PG_HOST=127.0.0.1 TEST_PG_PORT=5432 TEST_PG_USER=postgres TEST_PG_PASSWORD=postgres
export PARALLEL_SCHEMA=1 AUTHSEC_DEV_OUT=/tmp/authsec-ci AUTHSEC_TEST_DB_PREFIX=authsec_test_ci
scripts/dev.sh ci
