# SPEC: AuthSec production deployment on K3s

> **Status** (checked 2026-12-24 against the pipeline files on `ci/pipeline-only`)
>
> - **Built:** the root `Jenkinsfile` runs every test suite, builds, deploys and verifies every push or merge to `authsec-staging`. It is the only place the backend is tested, built or deployed; GitHub holds the code and runs no workflow but the public mirror.
> - **Written, applied by the operator:** `deploy/prod-pipeline-only.yaml`, which makes `authsec-prod` refuse an image change from anyone but the Jenkins deployer account. Check with `kubectl get validatingadmissionpolicybinding authsec-prod-pipeline-only`.
> - **Not checkable from this repository:** the cluster topology, the branch ruleset and the Jenkins jobs, which stand as recorded here.
> - Open hardening work on the deployment host is tracked by the operator, not in this public file.

## Live topology

As recorded in this doc; not visible in the repository and not re-verified on 2026-12-22.

| Item | Current value |
|---|---|
| Cluster | single-node K3s |
| Node | the production K3s node (`linux/amd64`, 16 CPU, 128 GiB; Hetzner) |
| Kubeconfig on node | `/etc/rancher/k3s/k3s.yaml` |
| Application namespace | `authsec-prod` |
| Database namespace | `database-prod` |
| OAuth namespace | `hydra-prod` |
| Vault namespace | `vault-prod` |
| Ingress namespace | `ingress` |
| Backend Deployment/container | `prod-authsec` / `prod-authsec` |
| UI Deployments | `prod-oai` (`app.authsec.ai`, `*.app.authsec.ai`); `prod-iga-console` (`iga.authsec.ai`, `iga.app.authsec.ai`) |
| Helm release | `prod` in `authsec-prod` (ownership only; not a pipeline) |
| UI | `https://app.authsec.ai` and `https://*.app.authsec.ai` |
| API and OAuth issuer | `https://prod.api.authsec.ai` |

Credentials and the verified SSH host-key fingerprint live only in
`SPEC-deployment-k3s.local.md`, which is **not in this repository** and is not
linked from it — a link would 404 for everyone who clones.

It is a local, operator-held file, mode `0600`, kept outside this repository.
`.gitignore:12` also covers `.claude/specs/*.local.md` here, so a copy placed
alongside these specs stays untracked.

If you do not have it, ask the operator — do not reconstruct it from the
cluster, and never paste its contents into a spec, a commit, an issue or a
chat message.

## Sources that deploy

Jenkins builds every deployed service from one branch of one repository (the
job table under "CI/CD standard" below). The backend is `authsec-ai/authsec` at
`authsec-staging`, built by the root `Jenkinsfile`. Nothing deploys from a local
working tree: `authsec-staging` accepts changes only through pull requests, every
merge to it deploys, and `authsec-prod` refuses an image change from anyone but
the Jenkins deployer account (`deploy/prod-pipeline-only.yaml`).

## Release invariants

- Jenkins builds one immutable `linux/amd64` image per commit,
  `authsec:<full sha>`, on the amd64 node (`Jenkinsfile` stage
  `Build and push`).
- Deployments point at the SHA tag, never at the mutable `production` tag.
  Jenkins moves `:production` only after the version check passes (stage
  `Promote :production`).
- Roll out backend first. Roll out the UI only after backend health, startup logs,
  migrations, OAuth discovery, and any new protected route are verified.
- The UI build must use `https://prod.api.authsec.ai` for both `VITE_API_URL` and
  `VITE_OAUTH_BASE_URL`.
- Never wipe a deployed namespace, PVC, Postgres database, or Vault data.
- Jenkins takes a `pg_dump` before every backend deploy (stage
  `Back up the database`). After a release containing migrations, verify
  `migration_logs`.
- A Helm upgrade re-renders the deployment from the `diy` chart: it resets the
  image to `:production` and drops every setting in "Settings applied by hand
  to the live deployment" below. Inspect the running image and re-check that
  table after any Helm operation.
- **Every deployable build carries its commit, and every deploy is verified
  against it.** Both services serve the same JSON shape — a shape that differed
  between them is one somebody reads wrong at 2am:

  | Service | Endpoint | Injected by |
  |---|---|---|
  | Backend | `GET /authsec/uflow/version` | `-ldflags` into `internal/buildinfo` |
  | Console | `GET /version` | Docker `ENV`, read by `server.js` at runtime |

  `scripts/check-deployed-version.sh` checks either — `SERVICE=ui` switches
  host and path. Exit **0** match, **1** mismatch, **2** cannot tell. A build
  without build args reports `injected: false` and exits 2, because "nobody can
  say what is running" is a different answer from "it is the wrong commit". A
  deploy is not finished until it exits 0.
- **A rollout to an unchanged tag does nothing.** Kubernetes sees no diff and
  keeps the cached image, so "I pushed `:production` and restarted" can leave
  the old binary serving with nothing on screen to say so. This is not
  hypothetical: production ran a pre-Phase-1 binary for days behind
  `authsec:production` while the code sat pushed. Deploy the SHA tag.
- **CI/CD standard: one road to production. GitHub holds the code; Jenkins
  tests, builds and deploys it, one build at a time.** (DevOps decision,
  2026-12-24, replacing the 2026-12-21 standard that ran the tests on GitHub.)

  1. **Tests run once, in Jenkins, before anything is pushed or deployed.**
     GitHub runs no checks (the backend keeps only the public mirror workflow).
     A merge or push to a deployed branch starts its Jenkins job; a failing
     check or test stops the build, nothing is pushed, and production stays on
     the last good image.
     - `authsec`: the repository checks on the agent (`scripts/dev.sh
       check-repo`) and every suite against a throwaway Postgres in the
       Dockerfile's test stage (`scripts/ci-test.sh`: vet, race, unit tests,
       the database-gated packages, flows, schema suites, `tests/integration`),
       beside the image build. The `authsec-staging` ruleset requires a pull
       request and forbids force pushes and deletion; it requires no GitHub
       check.
     - `authsec-IGA`: the Jenkins `Verify` stage (`npm run verify`).
     - `open-agent-identity` has no tests.
     - People run the same steps locally when they want (`make` in `authsec`);
       nothing requires it before a merge.

  2. **Jenkins builds once, deploys, verifies and promotes, one build at a
     time.** Jenkins runs in the cluster with a `docker:dind` sidecar. Each job builds one
     branch from the repository's root `Jenkinsfile`; other branches trigger
     nothing:

     | Job | Repository | Branch | Deployment |
     |---|---|---|---|
     | `authsec-backend` | `authsec-ai/authsec` | `authsec-staging` | `prod-authsec` |
     | `authsec-iga` | `authsec-ai/authsec-IGA` | `main` | `prod-iga-console` |
     | `open-agent-identity` | `authsec-ai/open-agent-identity` | `authsec-staging` | `prod-oai` |

     A push to that branch runs the tests (the backend's every suite, the
     console's `verify`; `open-agent-identity` has none), builds and pushes
     `<image>:<full sha>`, (backend only) `pg_dump`s to the PostgreSQL PVC
     before the new pods can migrate, points the deployment at the SHA tag,
     and fails unless the version endpoint reports that commit. A crashed
     rollout or a wrong commit rolls back to the digest that was running;
     migrations are not reverted. Only then is `:production` moved to the
     verified image, so a `helm upgrade` from the `diy` chart keeps it. These
     tests are the only gate.

     The controller must run one build at a time, so two builds never share the
     node's CPU or the one dind daemon. Each build logs in to the registry with
     its own `DOCKER_CONFIG`, so one build's logout cannot sign another out.

     The deploy credential needs only what `deploy/jenkins-deployer-rbac.yaml`
     grants (minted by `scripts/make-deployer-kubeconfig.sh`).

  3. **CI is bounded on the production node.** The Jenkins containers must have
     CPU and memory requests and limits, and a pinned image, in a manifest kept
     with the charts.

  4. **Tests do not depend on machine speed.** A console test that waits for
     the screen waits up to 4 s (console `src/test/setup.ts`), not Testing
     Library's 1 s default, which a busy builder exceeded.

  5. **Only the pipeline ships code.** `authsec-prod` refuses any request that
     adds or changes an image from `docker-repo-public.authnull.com` unless it
     comes from the Jenkins deployer account (`deploy/jenkins-deployer-rbac.yaml`,
     the kubeconfig in Jenkins' `k3s-config` credential); restarts, scaling and
     config changes that keep the images stay open. Only Jenkins' credential
     can push to the registry. Break-glass is deleting the policy binding, by a
     cluster admin, recorded in the incident (`deploy/prod-pipeline-only.yaml`).

  **Order still matters and no pipeline enforces it.** Backend first, console
  second: the console calls the API, and shipping it ahead of the endpoints it
  needs shows a customer errors that are not their problem.

  **There is no approval step.** Jenkins' tests are the gate; a merge to a
  deployed branch reaches the cluster unattended, and there is one cluster and
  it serves customers.

## Settings applied by hand to the live deployment

Some settings exist only on the running `prod-authsec` deployment, set with
`kubectl set env`. The Jenkins deploy changes only the image, so it keeps them,
but **anything that re-renders the deployment from a chart or manifest (a Helm
upgrade, a re-apply, a rebuilt cluster) silently drops them.** Whoever edits the
chart or recreates the deployment must re-apply every row below, or move it into
the source of truth and delete the row. **This table lists names and where the
value lives, never values.** Secret values are kept in a Kubernetes Secret or
Vault, not here and not in Git.

| Setting | Applied | Where the value lives | Read by | To restore |
|---|---|---|---|---|
| `IGA_POLICY=true` | 2026-10-12, by hand | plain env on `deploy/prod-authsec` (not secret) | Nothing: policy is always on (`services/iga_gov_gate.go:13-15`, `cmd/main.go:229`); `/api/iga/v1/capabilities` shows `policy.state` | Not needed; the variable is inert |
| `AZURE_AUTHSEC_CLIENT_ID`, `AZURE_AUTHSEC_TENANT_ID`, `AZURE_REDIRECT_URI`, `AZURE_AUTHSEC_CLIENT_SECRET` | 2026-10-12, by hand | Kubernetes Secret `azure-authsec` in `authsec-prod` (all four keys, including the secret); the deployment imports them with `kubectl set env --from=secret/azure-authsec`. Secret value is in no file or Git | `internal/azure/oauth.go:36-42` (`AppConfigFromEnv`); `GET /api/v1/auth/azure/callback` (`routes/routes.go:2006`) | recreate the Secret from the Entra app (client id, tenant id, a **new** client secret), then `kubectl -n authsec-prod set env deploy/prod-authsec --from=secret/azure-authsec` |

The redirect URI on the Entra app
registration must equal `AZURE_REDIRECT_URI` exactly.

## Pre-release migration rehearsal

Every merge to `authsec-staging` deploys to the customer-serving stack, so a
schema-bearing change is rehearsed before its pull request merges:

1. Export the live schema with `pg_dump --schema-only --no-owner --no-privileges`
   through the documented SSH access. Store it privately; do not upload customer
   data to CI artifacts.
2. Restore it into a new isolated scratch PostgreSQL database. Apply every pending
   numbered migration with `ON_ERROR_STOP=1`. Never point this rehearsal at the
   deployed database.
3. Load `001_bootstrap.sql` into a second scratch database. Compare columns,
   defaults, nullability, constraints and indexes for the affected tables against
   the upgraded schema. A successful migration alone does not establish parity.
4. Run the integration suite against the upgraded scratch schema and record the
   failures explicitly. Bootstrap-only validation misses upgrade-path defects.
5. The backend Jenkins job takes the pre-deploy dump itself, checks it with
   `pg_restore --list`, and keeps the newest 20 at
   `/bitnami/postgresql/authsec-release-backups/` on the PostgreSQL PVC, not in
   GitHub artifacts. This is a rollback copy, not an independent disaster
   recovery backup; retain the existing off-cluster backup procedure.

Each Jenkins job runs one build at a time (`disableConcurrentBuilds()`) and
attempts rollback only after its `kubectl set image` ran.

## Standard release

1. Open a pull request to `authsec-staging`. Run the tests your change touches
   (`make test-all` runs what the pipeline runs).
2. For a schema-bearing change, run the rehearsal above before merging.
3. Merge. The `authsec-backend` job runs the root `Jenkinsfile`: the repository
   checks and every suite beside the image build, push `authsec:<full sha>`, `pg_dump`,
   `kubectl set image` on `deploy/prod-authsec`, wait for the rollout, check
   that `/authsec/uflow/version` reports the commit, then move `:production`.
4. Verify, below. Release a dependent UI only after the backend passes.

### Verify

```bash
scripts/check-deployed-version.sh <full-sha>      # exit 0: this commit is serving
kubectl get deployment prod-authsec -n authsec-prod
kubectl logs deployment/prod-authsec -n authsec-prod -c prod-authsec --since=10m

curl -fsS https://prod.api.authsec.ai/authsec/uflow/health | jq .
curl -fsS https://prod.api.authsec.ai/.well-known/openid-configuration \
  | jq '.issuer,.token_endpoint,.jwks_uri'
SERVICE=ui scripts/check-deployed-version.sh <ui-sha>
```

Pass conditions:

- the version check exits 0;
- the Deployment is ready with zero new restarts;
- migrations report applied/skipped without failure;
- backend health is `healthy`;
- issuer, token endpoint, and JWKS use `prod.api.authsec.ai`.

## Rollback

Jenkins rolls back by itself when new pods crash or the version check fails.
To roll back by hand, inspect history before choosing a revision:

```bash
kubectl rollout history deployment/prod-authsec -n authsec-prod
```

Then roll back and wait for health:

```bash
kubectl rollout undo deployment/prod-authsec -n authsec-prod --to-revision=<revision>
kubectl rollout status deployment/prod-authsec -n authsec-prod --timeout=300s
```

The UI deployments (`prod-oai`, `prod-iga-console`) roll back the same way.

Application rollback does not reverse a database migration. Any non-additive
migration requires its own forward recovery plan and a restore-tested backup.
