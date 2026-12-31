#!/usr/bin/env bash
# Local entry points for checking, testing and running the backend: the steps
# the pipeline runs, with the test databases made for you. Use them through make
# (`make help`); every command prints one summary and where its logs are.
#
#   check            build, vet, gofmt and the repository checks, in parallel; no database
#   test             unit tests, and the packages that need IGA_TEST_DSN, on migrated databases
#   test-iga         tests/integration (IGA_TEST_DSN), split across fresh databases
#   test-flows       tests/integration/*/ (flows, onboarding) on the same Postgres (no Docker)
#   test-db-suites   igagraph, awsschedule, igagovschema and tests/ownership (split), on their own databases
#   test-all         all of the above
#   clean [all]      drop this branch's test databases (all: every authsec_test_*)
#   dev              start Postgres, Hydra and Vault, then run the backend
#
# The pipeline (Jenkinsfile) runs the same steps: check-repo on the Jenkins
# agent, ci inside the Dockerfile's test stage (scripts/ci-test.sh).
#
# Postgres: TEST_PG_HOST (with TEST_PG_PORT, TEST_PG_USER, TEST_PG_PASSWORD) if
# set; else a server on 127.0.0.1:5432 (Postgres.app, Homebrew); else the dev
# stack's on 55433, started with Docker if it is not running. The role must be
# a superuser: migrations create roles and row-level security. Test databases
# are named authsec_test_<branch>_* and are dropped and recreated on every run,
# so never point TEST_PG_* at a server holding data you need.
#
#   RUN=<regex>    only top-level tests matching it (test, test-iga)
#   SHARDS=<n>     parallel databases for tests/integration and tests/ownership (default: half the CPUs, 2 to 8)
#   FRESH=1        ignore go test's result cache (test)
#   AUTHSEC_TEST_DB_PREFIX, AUTHSEC_DEV_OUT   override the database prefix, log folder
set -o pipefail
cd "$(dirname "$0")/.." || exit 1

# Shells started by editors and agents often miss Homebrew, Go or Postgres.app.
for d in /opt/homebrew/bin /usr/local/bin /usr/local/go/bin \
	/Applications/Postgres.app/Contents/Versions/latest/bin; do
	case ":$PATH:" in *":$d:"*) ;; *) [ -d "$d" ] && PATH="$PATH:$d" ;; esac
done
export PATH

COMPOSE="docker compose -f deploy/dev/docker-compose.yml"
TOTP_TEST_KEY=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f # CI's test value

die() {
	echo "dev.sh: $*" >&2
	exit 2
}
need() { command -v "$1" >/dev/null 2>&1 || die "$1 not found. $2"; }

branch=$(git rev-parse --abbrev-ref HEAD 2>/dev/null)
[ "$branch" = HEAD ] && branch=$(git rev-parse --short HEAD 2>/dev/null)
slug=$(printf '%s' "${branch:-local}" | tr 'A-Z' 'a-z' | tr -c 'a-z0-9' '_' | cut -c1-20)
PREFIX=${AUTHSEC_TEST_DB_PREFIX:-authsec_test_$slug}
case $PREFIX in *test*) ;; *) die "AUTHSEC_TEST_DB_PREFIX must contain \"test\" (the schema suites refuse other names)" ;; esac
tmp=${TMPDIR:-/tmp}
OUT=${AUTHSEC_DEV_OUT:-${tmp%/}/authsec-dev/$slug}
mkdir -p "$OUT" || die "cannot create $OUT"

# ---------------------------------------------------------------- Postgres

pg_ok() { PGPASSWORD=$4 PGCONNECT_TIMEOUT=3 psql -h "$1" -p "$2" -U "$3" -d postgres -XAtqc 'select 1' >/dev/null 2>&1; }

# Sets the connection (host, port, role, password) and says which server it uses.
H='' P='' U='' W=''
pg_resolve() {
	[ -n "$H" ] && return 0
	need psql "Install Postgres.app or 'brew install libpq', or set TEST_PG_HOST."
	if [ -n "$TEST_PG_HOST" ]; then
		H=$TEST_PG_HOST P=${TEST_PG_PORT:-5432} U=${TEST_PG_USER:-postgres} W=${TEST_PG_PASSWORD:-postgres}
		pg_ok "$H" "$P" "$U" "$W" || die "cannot connect to $U@$H:$P (TEST_PG_*)"
	elif pg_ok 127.0.0.1 5432 "$USER" x; then
		H=127.0.0.1 P=5432 U=$USER W=x
	elif pg_ok 127.0.0.1 5432 postgres postgres; then
		H=127.0.0.1 P=5432 U=postgres W=postgres
	else
		if ! pg_ok 127.0.0.1 55433 postgres postgres; then
			need docker "No Postgres on 127.0.0.1:5432 either; start one or set TEST_PG_HOST."
			echo "Starting the dev stack's Postgres (Docker) ..."
			$COMPOSE up -d --wait postgres >"$OUT/compose.log" 2>&1 || die "docker compose failed: $OUT/compose.log"
		fi
		H=127.0.0.1 P=55433 U=postgres W=postgres
	fi
	# A password is always set: the backend's DSNs do not quote an empty one
	# (AS-203), and a trust-auth server ignores it.
	[ "$(q 'select rolsuper from pg_roles where rolname = current_user')" = t ] ||
		die "$U on $H:$P is not a superuser; migrations need one"
	echo "Postgres $H:$P as $U · databases ${PREFIX}_* · logs $OUT"
}

# psql as the resolved role; notices (drop ... if exists) stay quiet.
pg() { PGPASSWORD=$W PGCONNECT_TIMEOUT=5 PGOPTIONS=--client-min-messages=warning psql -h "$H" -p "$P" -U "$U" -X "$@"; }
q() { pg -d "${2:-postgres}" -Atq -v ON_ERROR_STOP=1 -c "$1"; }
dsn() { echo "host=$H port=$P user=$U password=$W dbname=$1 sslmode=disable"; }
dburl() { echo "postgres://$U:$W@$H:$P/$1?sslmode=disable"; }
fresh_db() { q "drop database if exists $1 with (force)" && q "create database $1${2:+ template $2}"; }

# One migrated template per set of migrations, kept between runs; every test
# database is a copy of it (seconds instead of migrating again). Applied the way
# CI applies them: every migrations/master file in order, each in one transaction.
TPL=${PREFIX}_tpl
template() {
	SUM=$(cat migrations/master/*.sql | cksum | cut -d' ' -f1)
	local sum="migrations $SUM"
	[ "$(q "select shobj_description(oid, 'pg_database') from pg_database where datname = '$TPL'")" = "$sum" ] && return 0
	echo "Migrating a template database (once per set of migrations) ..."
	fresh_db "$TPL" || die "cannot create $TPL"
	local f log=$OUT/migrate.log
	: >"$log"
	for f in migrations/master/*.sql; do
		echo "== $f" >>"$log"
		pg -d "$TPL" -q -v ON_ERROR_STOP=1 -1 -f "$f" >>"$log" 2>&1 || {
			tail -5 "$log" >&2
			die "migration failed: $f (log $log)"
		}
	done
	q "comment on database $TPL is '$sum'"
}

# ------------------------------------------------------------ parallel jobs

names=()
pids=()
logs=()

# job <name> <command...>: runs it in the background, output to its own log.
job() {
	local name=$1 log
	shift
	log=$OUT/$(printf '%s' "$name" | tr -c 'A-Za-z0-9' '-' | tr -s '-' | sed 's/-$//').log
	(
		t0=$(date +%s)
		"$@" >"$log" 2>&1
		echo "$? $(($(date +%s) - t0))" >"$log.rc"
	) &
	names+=("$name")
	pids+=($!)
	logs+=("$log")
}

# Why a log failed: failed tests with their messages, panics, compile and vet
# errors; else its tail. In a -v log (=== RUN lines) every t.Log line looks like
# a message, so each failed test shows only the last messages of its own run.
why() {
	local hits
	if grep -q '^=== RUN' "$1"; then
		hits=$(awk '
			/^=== (RUN|CONT) / { cur = $3; next }
			/^ +[^ ]+_test\.go:[0-9]+: / { n[cur]++; m[cur, n[cur]] = $0; next }
			/^ *--- FAIL: / { print; t = $3; for (i = n[t] > 6 ? n[t] - 5 : 1; i <= n[t]; i++) print m[t, i]; next }
			/^panic:|^FAIL|^[^ ]+\.go:[0-9]+(:[0-9]+)?: / { print }
		' "$1" | head -60)
	else
		hits=$(grep -E '^ *--- FAIL|^FAIL|^panic:|^[^ ]+\.go:[0-9]+(:[0-9]+)?: |^ +[^ ]+_test\.go:[0-9]+: ' "$1" | head -60)
	fi
	if [ -n "$hits" ]; then echo "$hits"; else tail -20 "$1"; fi
}

# Waits for every job, prints one line each and the reasons for failures.
# Returns the number that failed.
jobs_wait() {
	local i rc secs failed=0
	for i in "${!pids[@]}"; do wait "${pids[$i]}"; done
	for i in "${!names[@]}"; do
		rc=1 secs='?'
		[ -f "${logs[$i]}.rc" ] && read -r rc secs <"${logs[$i]}.rc"
		if [ "$rc" = 0 ]; then
			printf '  ok    %-34s %5ss\n' "${names[$i]}" "$secs"
		else
			printf '  FAIL  %-34s %5ss  %s\n' "${names[$i]}" "$secs" "${logs[$i]}"
			failed=$((failed + 1))
		fi
	done
	for i in "${!names[@]}"; do
		rc=1
		[ -f "${logs[$i]}.rc" ] && read -r rc secs <"${logs[$i]}.rc"
		[ "$rc" = 0 ] && continue
		printf '\n── %s\n' "${names[$i]}"
		why "${logs[$i]}" | sed 's/^/   /'
	done
	names=()
	pids=()
	logs=()
	return $failed
}

# ------------------------------------------------------------------ checks

# gofmt on the Go files this branch changes against authsec-staging. Not every
# file on staging is formatted, so it never checks the whole tree.
gofmt_changed() {
	local base files bad
	if base=$(git merge-base HEAD origin/authsec-staging 2>/dev/null); then
		files=$({
			git diff --name-only --diff-filter=AM "$base" -- '*.go'
			git ls-files -o --exclude-standard -- '*.go'
		} | sort -u)
	else
		echo "skipped: not a git checkout with origin/authsec-staging"
		return 0
	fi
	[ -z "$files" ] && echo "no changed Go files" && return 0
	bad=$(echo "$files" | xargs gofmt -l)
	[ -z "$bad" ] && echo "formatted" && return 0
	echo "gofmt would rewrite these (gofmt -w <file>):"
	echo "$bad" | sed 's/$/:1: not gofmt-formatted/'
	return 1
}

vet_all() { go vet ./... && go vet -tags integration ./tests/...; }

# Checks that read the repository with git, grep and curl; no Go or database.
start_repo_checks() {
	job "tenant-scoping ratchet" scripts/check-tenant-exempt.sh
	job "IGA isolation" scripts/ci-iga-isolation-check.sh
	job "migration hygiene" scripts/ci-migration-check.sh
	job "published templates" scripts/check-published-templates.sh
}

cmd_check() {
	need go "Install Go (brew install go)."
	echo "check: build, vet, gofmt and the repository checks"
	job "build" go build ./...
	job "vet (with integration tags)" vet_all
	job "gofmt (changed files)" gofmt_changed
	job "race (tests/unit)" go test -short -race ./tests/unit/
	start_repo_checks
	jobs_wait
}

cmd_check_repo() {
	echo "check-repo: repository checks"
	start_repo_checks
	jobs_wait
}

# --------------------------------------------------------------- test suites

# go test flags from FRESH and RUN, as arrays so a regex is never split or globbed.
test_args=()
[ -n "$FRESH" ] && test_args+=(-count=1)
[ -n "$RUN" ] && test_args+=(-run "$RUN")

# The database name carries the migrations' checksum: go test caches a result
# by the environment a test reads, so a schema change reruns every test that
# reads DB_NAME instead of reusing a result from the old schema.
unit_tests() {
	env -u IGA_TEST_DSN -u TEST_DATABASE_URL \
		DB_HOST="$H" DB_PORT="$P" DB_USER="$U" DB_PASSWORD="$W" DB_NAME="${PREFIX}_u$SUM" \
		DB_SSL_MODE=disable TOTP_ENCRYPTION_KEY=$TOTP_TEST_KEY \
		go test "${test_args[@]}" ./...
}

start_unit() {
	local db
	for db in $(q "select datname from pg_database where left(datname, ${#PREFIX} + 2) = '${PREFIX}_u'"); do
		q "drop database if exists $db with (force)"
	done
	fresh_db "${PREFIX}_u$SUM" "$TPL" || die "cannot create ${PREFIX}_u$SUM"
	job "unit tests (go test ./...)" unit_tests
}

cmd_test() {
	need go "Install Go (brew install go)."
	pg_resolve && template
	start_unit
	start_dsn_pkgs
	jobs_wait
}

# Packages whose tests need a database and that go test ./... skips: tests
# reading IGA_TEST_DSN or K8S_GRAPH_TEST_DSN (k8sgraph's behind -tags e2e) get
# a copy of the migrated template; tests reading TEST_DATABASE_URL rebuild
# their own schema and get an empty database. tests/integration and the three
# schema suites have their own steps.
dsn_pkgs() {
	# find + grep -l, not grep --include: BusyBox grep (the pipeline's Alpine
	# image) has no --include and would find nothing.
	find . -name '*_test.go' -not -path './.git/*' -exec grep -lE 'IGA_TEST_DSN|K8S_GRAPH_TEST_DSN|TEST_DATABASE_URL' {} + |
		sed -e 's|^\./||' -e 's|/[^/]*$||' | grep -vE '^tests/(integration|igagraph|awsschedule|igagovschema|ownership)(/|$)' | sort -u
}
dsn_pkg() {
	env IGA_TEST_DSN="$(dburl "$2")" K8S_GRAPH_TEST_DSN="$(dburl "$2")" TEST_DATABASE_URL="$(dburl "$3")" \
		TOTP_ENCRYPTION_KEY=$TOTP_TEST_KEY go test -count=1 -tags e2e "./$1/"
}
# start_dsn_pkgs [serial]: serial waits for each package before the next.
start_dsn_pkgs() {
	local p n=0 rc=0
	for p in $(dsn_pkgs); do
		n=$((n + 1))
		fresh_db "${PREFIX}_d$n" "$TPL" || die "cannot create ${PREFIX}_d$n"
		fresh_db "${PREFIX}_e$n" || die "cannot create ${PREFIX}_e$n"
		job "$p (database tests)" dsn_pkg "$p" "${PREFIX}_d$n" "${PREFIX}_e$n"
		[ "$1" = serial ] && { jobs_wait || rc=1; }
	done
	return $rc
}

# The harness builds its own databases under the prefix it is given, so each
# package gets one and the three run side by side.
flows_pkg() {
	env TESTSUPPORT_PG_HOST="$H" TESTSUPPORT_PG_PORT="$P" TESTSUPPORT_PG_USER="$U" \
		TESTSUPPORT_PG_PASSWORD="$W" TESTSUPPORT_PG_DB_PREFIX="${PREFIX}_$1" \
		go test -tags integration -count=1 "./tests/integration/$1/"
}

start_flows() {
	local p
	for p in tests/integration/*/; do
		p=${p%/}
		p=${p##*/}
		job "integration $p" flows_pkg "$p"
	done
}

cmd_test_flows() {
	need go "Install Go (brew install go)."
	pg_resolve
	start_flows
	jobs_wait
}

# These suites drop and rebuild their own schema, so each gets an empty
# database of its own (named with "test": they refuse anything else). One after
# another unless PARALLEL_SCHEMA=1: three schema rebuilds at once exhaust a
# default server's lock table (max_locks_per_transaction 64) and fail.
# S1_DSN: igagraph's fail-closed gate test (B14) reads the schema the suite's
# earlier tests built in the same database.
schema_suite() {
	env -u IGA_TEST_DSN TEST_DATABASE_URL="$(dburl "${PREFIX}_$1")" S1_DSN="$(dburl "${PREFIX}_$1")" \
		go test -count=1 "./tests/$1/..."
}
schema_suites() {
	local s rc=0
	for s in igagraph awsschedule igagovschema; do
		echo "== tests/$s"
		schema_suite "$s" || rc=1
	done
	return $rc
}

start_db_suites() {
	local s
	for s in igagraph awsschedule igagovschema; do
		fresh_db "${PREFIX}_$s" || die "cannot create ${PREFIX}_$s"
		[ -n "$PARALLEL_SCHEMA" ] && job "$s (own schema)" schema_suite "$s"
	done
	[ -z "$PARALLEL_SCHEMA" ] && job "schema suites (igagraph, awsschedule, igagovschema)" schema_suites
}

cmd_test_db_suites() {
	need go "Install Go (brew install go)."
	local rc=0
	pg_resolve
	start_db_suites
	jobs_wait || rc=1
	start_sharded ow ownership tests/ownership empty "$(ownership_shards)" || rc=1
	jobs_wait || rc=1
	shard_report ow ownership || rc=1
	return $rc
}

# One package's tests split across parallel databases: compile once, list the
# tests, deal them longest first (by the last run's timings) to n shards, each
# with its own database, run the shards side by side, then shard_report.
#   start_sharded <code> <label> <package dir> <template|empty> <n>
# template: IGA_TEST_DSN and DB_* name a copy of the migrated template.
# empty: TEST_DATABASE_URL names an empty database the tests build themselves.
shard_count() {
	local cpus n
	cpus=$(getconf _NPROCESSORS_ONLN 2>/dev/null || nproc 2>/dev/null || echo 4)
	n=${SHARDS:-$((cpus / 2))}
	[ -z "$SHARDS" ] && [ "$n" -lt 2 ] && n=2
	[ -z "$SHARDS" ] && [ "$n" -gt 8 ] && n=8
	[ "$n" -lt 1 ] && n=1
	echo "$n"
}

shard_run() {
	local code=$1 dir=$2 mode=$3 i=$4 db=${PREFIX}_${1}_$4
	local -a e=("TOTP_ENCRYPTION_KEY=$TOTP_TEST_KEY")
	if [ "$mode" = template ]; then
		e+=(IGA_TEST_DSN="$(dsn "$db")" DB_HOST="$H" DB_PORT="$P" DB_USER="$U" DB_PASSWORD="$W" DB_NAME="$db" DB_SSL_MODE=disable)
	else
		e+=(TEST_DATABASE_URL="$(dburl "$db")")
	fi
	cd "$dir" && env -u TEST_DATABASE_URL -u IGA_TEST_DSN "${e[@]}" \
		"$OUT/$code.test" -test.count=1 -test.timeout 30m -test.v \
		-test.run "^($(paste -s -d '|' "$OUT/$code.shard_$i"))\$"
}

start_sharded() {
	local code=$1 label=$2 dir=$3 mode=$4 n=$5 total i
	go test -tags integration -c -o "$OUT/$code.test" "./$dir" >"$OUT/$code.compile.log" 2>&1 ||
		{ why "$OUT/$code.compile.log"; return 1; }
	(cd "$dir" && TOTP_ENCRYPTION_KEY=$TOTP_TEST_KEY "$OUT/$code.test" -test.list "${RUN:-.*}") |
		grep -E '^(Test|Fuzz|Example)' >"$OUT/$code.tests" || { echo "$dir: no tests match RUN=$RUN"; return 1; }
	# Tests named in <dir>/run-alone.txt wait for run_alone, after the shards.
	: >"$OUT/$code.alone"
	[ -f "$dir/run-alone.txt" ] && grep -xF -f <(grep -v '^#' "$dir/run-alone.txt" | grep .) "$OUT/$code.tests" >"$OUT/$code.alone"
	grep -vxF -f <(cat "$OUT/$code.alone"; echo '#') "$OUT/$code.tests" >"$OUT/$code.dealt"
	total=$(grep -c . "$OUT/$code.dealt")
	[ "$n" -gt "$total" ] && n=$total
	rm -f "$OUT/$code".shard_* "$OUT/$label"-shard-*
	touch "$OUT/$code.durations"
	# FILENAME, not NR == FNR: the timings file is empty on a first run.
	awk 'FILENAME == ARGV[1] { d[$1] = $2; next }
		{ print $1, ($1 in d ? d[$1] : 1) }' "$OUT/$code.durations" "$OUT/$code.dealt" |
		sort -k2,2nr |
		awk -v n="$n" -v out="$OUT/$code.shard_" '{ b = 1; for (s = 2; s <= n; s++) if (load[s] < load[b]) b = s
			load[b] += $2; print $1 > (out b) }'
	echo "  $dir: $total tests on $n databases$([ -s "$OUT/$code.alone" ] && echo ", then $(grep -c . "$OUT/$code.alone") alone")"
	for i in $(seq 1 "$n"); do
		[ -s "$OUT/$code.shard_$i" ] || die "dealing the tests into $n shards failed"
		if [ "$mode" = template ]; then fresh_db "${PREFIX}_${code}_$i" "$TPL"; else fresh_db "${PREFIX}_${code}_$i"; fi ||
			die "cannot create ${PREFIX}_${code}_$i"
		job "$label shard $i/$n ($(grep -c . "$OUT/$code.shard_$i") tests)" shard_run "$code" "$dir" "$mode" "$i"
	done
}

# The tests start_sharded held back (run-alone.txt): one more database, run
# when nothing else is, because they measure a time budget that a busy machine
# exhausts.  run_alone <code> <label> <package dir> <template|empty>
run_alone() {
	local code=$1 label=$2 dir=$3 mode=$4
	[ -s "$OUT/$code.alone" ] || return 0
	cp "$OUT/$code.alone" "$OUT/$code.shard_alone"
	if [ "$mode" = template ]; then fresh_db "${PREFIX}_${code}_alone" "$TPL"; else fresh_db "${PREFIX}_${code}_alone"; fi ||
		die "cannot create ${PREFIX}_${code}_alone"
	job "$label shard alone ($(grep -c . "$OUT/$code.alone") tests)" shard_run "$code" "$dir" "$mode" alone
	jobs_wait
}

# Totals across a sharded run, failed tests by name, tests a crash never
# reached; keeps each test's time for the next run's dealing.
#   shard_report <code> <label>
shard_report() {
	local code=$1 label=$2 failed notrun
	cat "$OUT/$label"-shard-*.log 2>/dev/null |
		sed -nE 's/^--- (PASS|FAIL|SKIP): ([^ ]+) \(([0-9.]+)s\)$/\1 \2 \3/p' >"$OUT/$code.results"
	awk '{ print $2, $3 }' "$OUT/$code.results" | cat "$OUT/$code.durations" - |
		awk '{ d[$1] = $2 } END { for (k in d) print k, d[k] }' >"$OUT/$code.durations.new" &&
		mv "$OUT/$code.durations.new" "$OUT/$code.durations"
	failed=$(grep -c '^FAIL ' "$OUT/$code.results")
	notrun=$(comm -23 <(sort -u "$OUT/$code.tests") <(awk '{ print $2 }' "$OUT/$code.results" | sort -u) | grep -c .)
	printf '  %s: %s tests, %s passed, %s failed, %s skipped, %s not run (a shard crashed)\n' "$label" \
		"$(grep -c . "$OUT/$code.tests")" "$(grep -c '^PASS ' "$OUT/$code.results")" "$failed" \
		"$(grep -c '^SKIP ' "$OUT/$code.results")" "$notrun"
	grep '^FAIL ' "$OUT/$code.results" | awk '{ print "  failed: " $2 }'
	[ "$failed" -eq 0 ] && [ "$notrun" -eq 0 ]
}

cmd_test_iga() {
	need go "Install Go (brew install go)."
	pg_resolve && template
	local rc=0
	echo "test-iga:"
	start_sharded it integration tests/integration template "$(shard_count)" || return 1
	jobs_wait || rc=1
	run_alone it integration tests/integration template || rc=1
	shard_report it integration || rc=1
	return $rc
}

# tests/ownership rebuilds the whole schema for every test (minutes when run
# serially, past go test's 10-minute limit on the build node), so it is split
# like tests/integration, on empty databases. One database on a small lock
# table, where parallel schema builds run out of shared memory.
ownership_shards() { if [ "$(q "show max_locks_per_transaction")" -lt 256 ]; then echo 1; else shard_count; fi; }

# Compiles every package and test once before the suites start. Started cold
# together, each go test compiles the same large SDK packages at once
# (Microsoft Graph, AWS EC2) and an 8 GB machine runs out of memory.
warm_cache() { vet_all && go test -count=1 -race -exec true ./tests/unit/ >/dev/null; }

# Every database suite, after pg_resolve and template: the unit tests, the
# database-gated packages, flows, the schema suites, then tests/integration.
# A server with a default lock table (max_locks_per_transaction 64, as
# Postgres.app and Homebrew ship) cannot hold several schema builds at once and
# answers "out of shared memory"; there the schema-heavy steps take turns.
run_suites() {
	local failed=0 locks
	locks=$(q "show max_locks_per_transaction")
	job "race (tests/unit)" go test -short -race ./tests/unit/
	start_unit
	start_flows
	if [ "${locks:-0}" -lt 256 ]; then
		echo "  (max_locks_per_transaction is $locks here: schema-heavy steps run in turn; 1024 runs them together)"
		jobs_wait || failed=1
		start_dsn_pkgs serial || failed=1
		start_db_suites
		jobs_wait || failed=1
		start_sharded ow ownership tests/ownership empty 1 || failed=1
	else
		start_dsn_pkgs
		start_db_suites
		start_sharded ow ownership tests/ownership empty "$(shard_count)" || failed=1
	fi
	jobs_wait || failed=1
	shard_report ow ownership || failed=1
	echo
	cmd_test_iga || failed=1
	return $failed
}

cmd_test_all() {
	need go "Install Go (brew install go)."
	local failed=0
	cmd_check || failed=1
	if grep -q '^0 ' "$OUT/build.log.rc" 2>/dev/null; then
		echo
		echo "test: every suite"
		pg_resolve && template
		run_suites || failed=1
	else
		echo "build failed; tests not run"
	fi
	return $failed
}

# The pipeline's test stage (scripts/ci-test.sh starts its Postgres): every
# suite; the repository checks run on the Jenkins agent, which has git.
cmd_ci() {
	pg_resolve && template
	echo "ci: vet and compile once"
	job "vet, compile" warm_cache
	jobs_wait || return 1
	echo
	echo "ci: every suite"
	run_suites
}

cmd_clean() {
	pg_resolve
	local pat=${PREFIX}_ db
	[ "$1" = all ] && pat=authsec_test_
	# The flows harness marks its databases as templates, which cannot be
	# dropped until unmarked.
	for db in $(q "select datname from pg_database where left(datname, ${#pat}) = '$pat'"); do
		q "alter database $db is_template false" && q "drop database if exists $db with (force)" && echo "dropped $db"
	done
	# Only the files this script writes: AUTHSEC_DEV_OUT may name any folder.
	rm -f "$OUT"/*.log "$OUT"/*.rc "$OUT"/shard_* "$OUT"/integration.test \
		"$OUT"/tests "$OUT"/results "$OUT"/durations
	rmdir "$OUT" 2>/dev/null
	return 0
}

cmd_dev() {
	need docker "Install Docker Desktop."
	need go "Install Go (brew install go)."
	docker info >/dev/null 2>&1 || die "Docker is not running; start Docker Desktop."
	local port
	if lsof -nP -iTCP:7468 -sTCP:LISTEN >/dev/null 2>&1; then die "port 7468 is in use (another backend?)"; fi
	# The stack's ports, unless the stack itself holds them.
	if [ -z "$($COMPOSE ps -q 2>/dev/null)" ]; then
		for port in 55433 4444 4445 8200; do
			lsof -nP -iTCP:$port -sTCP:LISTEN >/dev/null 2>&1 &&
				die "port $port is in use by another process: $(lsof -nP -iTCP:$port -sTCP:LISTEN | awk 'NR == 2 { print $1 " (pid " $2 ")" }')"
		done
	fi
	echo "Starting Postgres, Hydra and Vault ..."
	$COMPOSE up -d --wait postgres hydra vault || die "docker compose failed"
	$COMPOSE up vault-init >/dev/null || die "vault-init failed"
	echo "Backend on http://localhost:7468 (migrations run at start; OTPs are printed here)"
	set -a && . deploy/dev/dev.env && set +a
	exec go run ./cmd
}

case $1 in
check) cmd_check ;;
check-repo) cmd_check_repo ;;
ci) cmd_ci ;;
gofmt) gofmt_changed ;;
test) cmd_test ;;
test-iga) cmd_test_iga ;;
test-flows) cmd_test_flows ;;
test-db-suites) cmd_test_db_suites ;;
test-all) cmd_test_all ;;
clean) cmd_clean "$2" ;;
dev) cmd_dev ;;
*) sed -n '2,29p' "$0" | sed 's/^# \{0,1\}//'; [ -z "$1" ] || exit 2 ;;
esac
