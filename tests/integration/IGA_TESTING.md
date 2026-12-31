# Testing the Agentic IGA flow

> **Status (checked 2026-12-22 against authsec-staging 87e3ee00):** the automated tests use the fixture provider; on a running server, GitHub scans under `/api/iga/v1` answer 503 `provider_unavailable` unless `IGA_GITHUB_LIVE=1` and Vault are configured (`controllers/platform/iga_controller.go:75-98`).

Two ways to exercise it: the automated integration test (fast, deterministic,
no tenant needed) and a manual curl walkthrough against a running server.

The automated test never touches a real GitHub tenant: it runs the provider
interface's fixture-backed implementation. A running server has no fixture
provider. Its live GitHub client is opt-in (`IGA_GITHUB_LIVE=1`, plus Vault and
a GitHub App), and the code records its endpoint shapes as not confirmed
against a real tenant (`controllers/platform/iga_controller.go:70-74`).

---

## A. Automated integration test

Exercises the whole pipeline against a real Postgres: connect → verify →
enumerate → classify → project → coverage, plus webhook ingress and the worker.

### 1. Create a scratch database

Never run this against a database you care about — the bootstrap is
single-state and assumes an empty database.

```bash
docker exec postgres psql -U authsec -d postgres \
  -c "DROP DATABASE IF EXISTS iga_test;" \
  -c "CREATE DATABASE iga_test;"

docker cp migrations/master/001_bootstrap.sql postgres:/tmp/bootstrap.sql
docker exec postgres psql -U authsec -d iga_test -v ON_ERROR_STOP=1 -q -f /tmp/bootstrap.sql

# expect a non-zero count: bootstrap creates every iga_* table of the current schema
docker exec postgres psql -U authsec -d iga_test -tAc \
  "SELECT count(*) FROM information_schema.tables WHERE table_name LIKE 'iga_%';"
```

### 2. Run the test

```bash
export IGA_TEST_DSN="host=localhost port=5432 user=authsec password=<pw> dbname=iga_test sslmode=disable"
go test ./tests/integration/ -run TestIGA -v
```

Without `IGA_TEST_DSN` the tests skip, so plain `go test ./...` stays green.

`-run TestIGA` also matches five other tests in this package
(`TestIGAAccessGraph`, `TestIGACheckpointsAndSurvivorship`,
`TestIGACursorPagination`, `TestIGADeletionSafety`,
`TestIGADeniedScopeIsNotEmptiedByAnotherScopesSuccess`).
`.github/workflows/pr-checks.yml` records `TestIGACheckpointsAndSurvivorship` as
a known failure.

### If the host cannot reach the container

If a native PostgreSQL service owns host port 5432, Docker's published port
never reaches the container. Symptom: `password authentication
failed` from the host while `docker exec psql` works fine. Cross-compile the
test and run it inside the Docker network instead:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -o /tmp/iga_test.bin ./tests/integration/

docker run -d --name igarun --network <postgres-container-network> alpine sleep 1200
docker cp /tmp/iga_test.bin igarun:/iga_test && docker exec igarun chmod +x /iga_test

docker exec -e IGA_TEST_DSN="host=postgres port=5432 user=<u> password=<pw> dbname=iga_test sslmode=disable" \
  igarun /iga_test -test.run TestIGA -test.v

docker rm -f igarun
```

### What the four tests in `iga_flow_test.go` assert

**`TestIGABindingSecurity`** — the two ways an installation could bind to the
wrong tenant.

| Assertion | Why it matters |
|---|---|
| A spoofed installation id is refused | Setup-URL ids are attacker-supplied; the installation account must match the authenticated admin |
| The honest case verifies | The guard is not just blocking everything |
| A second workspace cannot claim the same installation | The unique index that deliberately *excludes* `workspace_id` |
| An unverified re-auth is still allowed | An abandoned authorization must not permanently block a retry |

**`TestIGAScanPipeline`** — the enumeration funnel end to end, over three
deliberately different repositories: one with a provider-declared agent, one
with only a weak workflow signal *and* a truncated tree, one that 403s.

| Assertion | Why it matters |
|---|---|
| Scan is `succeeded` **and** authoritative | An interrupted scan must never prove deletion |
| Exactly **1** auto-confirmed agent | Only `platform_declared` may auto-confirm |
| The workflow signal stays a **pending candidate** | Weak evidence never silently becomes an agent |
| The App installation became an **identity**, not an agent | Lane C is not Lane A |
| The `langchain` dependency proposed **nothing** | A framework dependency is never sufficient |
| No secret value or prompt body persisted | Only the secret *name* is kept, as redacted evidence |
| Truncated tree → `partial`, not a smaller complete count | This is how "0 agents" gets manufactured |
| 403 scope → `partial` with a denied count | Permission loss is not absence |
| Operational issues recorded separately | A scan failure is not an agent-risk finding |
| Rescan **skipped 2** blobs, **fetched 0** | Cheap refresh via the stored blob SHA |
| Agent drills down to supporting observations | Every canonical fact resolves to evidence |

**`TestIGACandidateDecisionConcurrency`**

| Assertion | Why it matters |
|---|---|
| A stale `expected_version` is refused | Lost updates rejected, not last-write-wins |
| The correct version confirms and creates one agent | |
| A human-confirmed but weakly-evidenced agent gets `rollup_state=unknown` | Confirming does not upgrade the underlying evidence |
| A decided candidate cannot be decided twice | |

**`TestIGAWebhookIngress`**

| Assertion | Why it matters |
|---|---|
| Bad signature rejected **and zero jobs queued** | An invalid signature must not touch durable work |
| Valid signature + unknown installation → binding failure | The payload's installation id never authorizes |
| Valid + bound → accepted, exactly 1 job | |
| Redelivery → 1 delivery, 1 job, 1 effect | `X-GitHub-Delivery` is the idempotency key |
| Worker claims and completes it | |
| Empty queue is not an error | |

### Expected output

```
--- PASS: TestIGABindingSecurity
--- PASS: TestIGAScanPipeline
      scan: scopes=3 source_objects=5 observations=5 candidates=3 confirmed=1 fetched=2 skipped=0
      PASS: rescan skipped 2 unchanged blobs, fetched 0
--- PASS: TestIGACandidateDecisionConcurrency
--- PASS: TestIGAWebhookIngress
PASS
```

---

## B. Manual walkthrough

Needs a running server, a bearer token, and a role holding `iga:admin`,
`iga:read` and `iga:review`. The workspace comes from the token — it is never
accepted from a body or query parameter. Verification needs Vault and the
workspace's GitHub App; scans also need `IGA_GITHUB_LIVE=1` on the server.

```bash
TOKEN="<bearer>"
H=(-H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json")
BASE=http://localhost:8080/api/iga/v1
```

### 1. Create an integration

```bash
curl -s "${H[@]}" -X POST $BASE/integrations -d '{
  "provider":"github","provider_host":"github.com",
  "app_registration_id":"app-1",
  "requested_permissions":{"contents":"read","administration":"read"}
}'
```

`status: pending`, `verified_at: null`. Note the `id`.

### 2. Verify the binding

```bash
curl -s "${H[@]}" -X POST $BASE/integrations/$IID/verify -d '{
  "installation_id":"12345","account_native_id":"acme"
}'
```

The server confirms the installation with GitHub through the workspace's App
and records the permissions GitHub reports (`services/iga_service.go:288-328`).
Now try the spoof — the same call with `"account_native_id":"attacker"`, or an
installation id that is not one of the App's installations, must return
**403 `binding_failed`**. Without Vault, every verification returns
`binding_failed`.

### 3. Scan

```bash
curl -s "${H[@]}" -X POST "$BASE/integrations/$IID/scans?mode=full"
```

Returns a report with separate counts and per-scope coverage. Without
`IGA_GITHUB_LIVE=1`, or with Vault unreachable, it returns **503
`provider_unavailable`** with the reason.

### 4. Read the results — note they are separate routes

```bash
curl -s "${H[@]}" "$BASE/integrations/$IID/coverage"      # no averaged percentage
curl -s "${H[@]}" "$BASE/agents"                          # confirmed only
curl -s "${H[@]}" "$BASE/classification-candidates"       # candidates only
curl -s "${H[@]}" "$BASE/integrations/$IID/source-health" # operational issues
curl -s "${H[@]}" "$BASE/agents/$AID/evidence"            # drill-down
```

### 5. Decide a candidate

```bash
curl -s "${H[@]}" -X POST $BASE/classification-candidates/$CID/decisions \
  -d '{"decision":"confirmed","reason":"reviewed","expected_version":1}'
```

Repeat with a wrong `expected_version` → **409 `version_conflict`**.

### 6. Webhook

```bash
SECRET="$IGA_GITHUB_WEBHOOK_SECRET"
BODY='{"action":"created"}'
SIG="sha256=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$SECRET" | awk '{print $2}')"

curl -s -X POST "http://localhost:8080/api/iga/v1/webhooks/github/app-1" \
  -H "X-GitHub-Delivery: d-1" -H "X-GitHub-Event: installation_repositories" \
  -H "X-GitHub-Installation-ID: 12345" -H "X-Hub-Signature-256: $SIG" \
  -H "Content-Type: application/json" -d "$BODY"
```

- Correct signature + known installation → **202**
- Same delivery id again → **202** with `"redelivery": true`, no second job
- Tampered signature → **401**, and `iga_durable_jobs` gains nothing

---

## C. Direct SQL checks

```sql
-- coverage is per scope and class, and is never averaged
SELECT object_class, state, reason_code, inspected_count, denied_count
  FROM iga_coverage_states WHERE workspace_id = :ws;

-- confirmed agents and candidates are separate counts
SELECT 'confirmed_agents' AS k, count(*) FROM iga_agents WHERE workspace_id = :ws
UNION ALL
SELECT 'pending_candidates', count(*) FROM iga_classification_candidates
 WHERE workspace_id = :ws AND state = 'pending';

-- no secret material anywhere in the evidence
SELECT count(*) AS must_be_zero FROM iga_observations
 WHERE workspace_id = :ws AND fact_payload::text ~* '(sk-|BEGIN.*PRIVATE KEY|password)';

-- every agent resolves to evidence
SELECT a.id, count(l.id) AS supporting
  FROM iga_agents a
  LEFT JOIN iga_observation_links l
    ON l.target_kind='agent' AND l.target_id=a.id AND l.workspace_id=a.workspace_id
 WHERE a.workspace_id = :ws GROUP BY a.id;
```

---

## What is NOT covered

- **No live GitHub call in these tests.** The provider is a fixture. Real
  endpoints, per-plan availability, rate-limit behaviour and token minting are
  Stage-0 work and cannot be tested without a tenant.
- **The rule catalogue is v1.0.0 with 14 rules and 42 fixtures**
  (`docs/IGA_RULE_CATALOGUE.md`), but its precision is still UNMEASURED. Every
  rule has a true-positive, a near-miss and an adversarial fixture, and the
  documented over-matches and blind spots are asserted so they stay honest —
  none of which is the same as measured precision on a labelled corpus. Until
  that exists no rule may auto-classify, and only HIGH confidence may be
  counted as an agent at all.
- **No scale or cadence benchmark.** Scan duration, API-call cost and safe
  refresh interval are explicitly must-not-guess and need a measured tenant run.
- **No live-tenant proof of the recovery path.** `GitHubProvider.ListTreeDir`
  (the per-directory fallback used when a tree truncates) is exercised only
  against the fixture provider, so its `<ref>:<path>` URL form is unverified
  until Stage-0.
- **These tests do not gate a merge.** Every test in this directory skips
  unless `IGA_TEST_DSN` is set. The full suite runs only in the opt-in
  `integration-tests` job of `.github/workflows/pr-checks.yml` (PR label
  `run-integration`), which is not part of the merge gate;
  `.github/workflows/go-ci.yml` sets `IGA_TEST_DSN` for two evidence-path tests
  only, and the Jenkinsfile's test stage does not run `tests/integration`. The
  catalogue fixtures and the redaction and staleness tests were deliberately
  written as UNIT tests (`go test ./services/ ./models/`), and both Go CI and
  the Jenkinsfile (`Jenkinsfile:95`) run both packages, so at least the
  coverage claim and the redaction guarantee are gated.
