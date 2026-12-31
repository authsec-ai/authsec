// AuthSec backend (github.com/authsec-ai/authsec): test, build, push and
// deploy to authsec-prod-1. This is the only place the backend is tested,
// built or deployed: GitHub holds the code and starts this job on a push or
// merge, and runs nothing. authsec-prod refuses an image change from anyone
// but this pipeline's deployer account (deploy/prod-pipeline-only.yaml).
//   1. at the same time: the repository checks on the agent (scripts/dev.sh
//      check-repo), every test suite against a throwaway Postgres (the
//      Dockerfile's test stage, scripts/ci-test.sh) and the image build, on
//      shared Go caches; push authsec:<full git sha> only when all pass
//   2. back up the prod database (pg_dump on the PostgreSQL volume)
//   3. point deploy/prod-authsec at authsec:<sha>, wait for the rollout
//   4. check that /authsec/uflow/version reports this commit
//   5. move authsec:production to the verified image, so that a later
//      `helm upgrade` from the diy chart (which uses :production) keeps it
//   A crashed rollout or a failed version check rolls back to the image that
//   was running. Migrations are NOT reverted; the backup is for that.
//
// Only the branch in DEPLOY_BRANCH deploys; other branches test and build.
//
// Jenkins runs in the same cluster (namespace jenkins) with a docker:dind
// sidecar on the amd64 node: plain `docker build`, no emulation. The agent
// has docker, kubectl, git and curl (no jq, helm or python, so none are used).
// Builds of other jobs (the console, open-agent-identity) run at the same time
// on the same controller and dind daemon, so each build keeps its registry
// login in its own DOCKER_CONFIG (see Prepare).
//
// Jenkins credentials:
//   docker-creds   username + password for docker-repo-public.authnull.com
//   k3s-config     secret file: a kubeconfig for the jenkins-deployer
//                  ServiceAccount (deploy/jenkins-deployer-rbac.yaml, minted by
//                  scripts/make-deployer-kubeconfig.sh); this file needs no more
//   apauthnull     GitHub credentials, set on the job's SCM (not used here)
pipeline {
    agent any
    environment {
        REGISTRY       = 'docker-repo-public.authnull.com'
        IMAGE          = 'docker-repo-public.authnull.com/authsec'
        REGISTRY_CREDS = credentials('docker-creds')
        DOCKER_BUILDKIT = '1'
        NAMESPACE      = 'authsec-prod'
        DEPLOYMENT     = 'prod-authsec'
        CONTAINER      = 'prod-authsec'
        VERSION_URL    = 'https://prod.api.authsec.ai/authsec/uflow/version'
        DEPLOY_BRANCH  = 'authsec-staging'
        // Database the backend migrates (see the backup stage).
        DB_NAMESPACE   = 'database-prod'
        DB_POD         = 'postgresql-primary-0'
    }
    triggers {
        githubPush()
    }
    options {
        buildDiscarder logRotator(artifactNumToKeepStr: '10', numToKeepStr: '20')
        disableConcurrentBuilds()
        timeout(time: 60, unit: 'MINUTES')
    }

    stages {
        stage('Prepare') {
            steps {
                script {
                    env.GIT_SHA  = sh(script: 'git rev-parse HEAD', returnStdout: true).trim()
                    env.BUILT_AT = sh(script: 'date -u +%Y-%m-%dT%H:%M:%SZ', returnStdout: true).trim()
                    // Multibranch jobs set BRANCH_NAME; a plain pipeline job sets
                    // GIT_BRANCH to origin/<branch>.
                    env.BRANCH   = (env.BRANCH_NAME ?: env.GIT_BRANCH ?: '').replaceFirst('^origin/', '')
                    env.DEPLOY   = (env.BRANCH == env.DEPLOY_BRANCH) ? 'true' : 'false'
                    // This build's own registry login. With the shared
                    // ~/.docker/config.json, another job's `docker logout` signed
                    // this build out mid-push ("unauthorized") or before the
                    // :production promote (401). Removed again in post.
                    env.DOCKER_CONFIG = "${env.WORKSPACE}@tmp/docker-config-${env.BUILD_NUMBER}"
                    echo "Commit ${env.GIT_SHA} on '${env.BRANCH}' -> ${env.IMAGE}:${env.GIT_SHA} (deploy: ${env.DEPLOY})"
                }
                sh '''
                    set -e
                    (umask 077 && mkdir -p "$DOCKER_CONFIG")
                    echo "$REGISTRY_CREDS_PSW" | docker login "$REGISTRY" -u "$REGISTRY_CREDS_USR" --password-stdin
                '''
            }
        }

        // The checks, the tests and the image build run at the same time. Tests
        // and the build run inside the Dockerfile (the dind daemon cannot see
        // the Jenkins workspace) and share the daemon's Go module and build
        // caches, so a commit compiles only what it changed. The repository
        // checks need git, which the build context leaves out, so they run on
        // the agent. Nothing is pushed unless all three pass.
        stage('Test and build') {
            failFast true
            parallel {
                stage('Checks') {
                    steps {
                        sh 'scripts/dev.sh check-repo'
                    }
                }
                stage('Test') {
                    steps {
                        sh '''
                            set -e
                            docker build --progress=plain --platform linux/amd64 \
                              --target test --output type=cacheonly .
                        '''
                    }
                }
                stage('Build') {
                    steps {
                        sh '''
                            set -e
                            docker build --progress=plain --platform linux/amd64 \
                              --build-arg GIT_COMMIT="$GIT_SHA" \
                              --build-arg GIT_BRANCH="$BRANCH" \
                              --build-arg BUILT_AT="$BUILT_AT" \
                              -t "$IMAGE:$GIT_SHA" .
                        '''
                    }
                }
            }
        }

        stage('Push') {
            steps {
                sh '''
                    set -e
                    docker push "$IMAGE:$GIT_SHA"
                '''
            }
        }

        stage('Back up the database') {
            when { environment name: 'DEPLOY', value: 'true' }
            steps {
                withCredentials([file(credentialsId: 'k3s-config', variable: 'KUBECONFIG')]) {
                    // Into /bitnami/postgresql/authsec-release-backups on the
                    // PostgreSQL volume; the newest 20 dumps are kept.
                    sh '''
                        set -e
                        kubectl -n "$DB_NAMESPACE" exec "$DB_POD" -- \
                          env AUTHSEC_RELEASE="$GIT_SHA-jenkins-$BUILD_NUMBER" sh -ec '
                            umask 077
                            backup_dir=/bitnami/postgresql/authsec-release-backups
                            mkdir -p "$backup_dir"
                            backup="$backup_dir/authprod-$AUTHSEC_RELEASE.dump"
                            rm -f "$backup_dir"/*.partial
                            export PGPASSWORD="$(cat "$POSTGRES_POSTGRES_PASSWORD_FILE")"
                            db_kb=$(( $(psql -U postgres -d "$POSTGRES_DATABASE" -tAc "SELECT pg_database_size(current_database())") / 1024 ))
                            free_kb=$(df -Pk "$backup_dir" | tail -1 | tr -s " " | cut -d " " -f 4)
                            if [ "$free_kb" -lt "$db_kb" ]; then
                              echo "Not enough space for a backup: ${free_kb} KiB free, database is ${db_kb} KiB." >&2
                              exit 1
                            fi
                            pg_dump -U postgres -d "$POSTGRES_DATABASE" -Fc > "$backup.partial"
                            test -s "$backup.partial"
                            pg_restore --list "$backup.partial" > /dev/null
                            mv "$backup.partial" "$backup"
                            ls -la "$backup"
                            ls -1t "$backup_dir"/authprod-*.dump | tail -n +21 | xargs -r rm -f
                          '
                    '''
                }
            }
        }

        stage('Deploy and verify') {
            when { environment name: 'DEPLOY', value: 'true' }
            steps {
                withCredentials([file(credentialsId: 'k3s-config', variable: 'KUBECONFIG')]) {
                    sh '''
                        set -e
                        # The image digest that is running now: the rollback target.
                        PREV=$(kubectl -n "$NAMESPACE" get pods -l "app=$DEPLOYMENT" \
                          -o jsonpath="{.items[0].status.containerStatuses[?(@.name==\\"$CONTAINER\\")].imageID}")
                        echo "Running before this deploy: ${PREV:-<none>}"

                        rollback() {
                          if [ -z "$PREV" ]; then
                            echo "No previous digest recorded; roll back by hand: kubectl -n $NAMESPACE rollout undo deploy/$DEPLOYMENT" >&2
                            return
                          fi
                          echo "Rolling back to $PREV" >&2
                          kubectl -n "$NAMESPACE" set image "deploy/$DEPLOYMENT" "$CONTAINER=$PREV"
                          kubectl -n "$NAMESPACE" annotate "deploy/$DEPLOYMENT" --overwrite \
                            kubernetes.io/change-cause="rollback from $GIT_SHA (jenkins #$BUILD_NUMBER)"
                          kubectl -n "$NAMESPACE" rollout status "deploy/$DEPLOYMENT" --timeout=5m || true
                          echo "Migrations from $GIT_SHA were NOT reverted; the backup is on the PostgreSQL volume." >&2
                        }

                        kubectl -n "$NAMESPACE" set image "deploy/$DEPLOYMENT" "$CONTAINER=$IMAGE:$GIT_SHA"
                        kubectl -n "$NAMESPACE" annotate "deploy/$DEPLOYMENT" --overwrite \
                          kubernetes.io/change-cause="deploy $GIT_SHA (jenkins #$BUILD_NUMBER)"

                        if ! kubectl -n "$NAMESPACE" rollout status "deploy/$DEPLOYMENT" --timeout=20m; then
                          restarts=$(kubectl -n "$NAMESPACE" get pods -l "app=$DEPLOYMENT" \
                            -o jsonpath="{.items[*].status.containerStatuses[?(@.name==\\"$CONTAINER\\")].restartCount}" \
                            | tr ' ' '\\n' | awk '{s+=$1} END {print s+0}')
                          if [ "$restarts" -gt 0 ]; then
                            echo "New pods restarted ($restarts restarts)." >&2
                            rollback
                          else
                            echo "Rollout still in progress after 20 minutes with no crash: a migration may be running. NOT rolling back; check the pod logs." >&2
                          fi
                          exit 1
                        fi

                        # Wait up to 5 minutes for the public endpoint to report this commit.
                        i=0
                        while :; do
                          got=$(curl -fsS --max-time 10 "$VERSION_URL" 2>/dev/null \
                            | sed -n 's/.*"commit":"\\([0-9a-f]*\\)".*/\\1/p')
                          [ "$got" = "$GIT_SHA" ] && break
                          i=$((i + 1))
                          if [ "$i" -ge 30 ]; then
                            echo "$VERSION_URL reports '${got:-nothing}', expected $GIT_SHA." >&2
                            rollback
                            exit 1
                          fi
                          sleep 10
                        done
                        echo "Verified: $VERSION_URL reports $GIT_SHA"
                    '''
                }
            }
        }

        stage('Promote :production') {
            when { environment name: 'DEPLOY', value: 'true' }
            steps {
                sh '''
                    set -e
                    docker buildx imagetools create --tag "$IMAGE:production" "$IMAGE:$GIT_SHA"
                    echo ":production now points at $GIT_SHA"
                '''
            }
        }
    }
    post {
        always {
            sh '''
                docker rmi "$IMAGE:$GIT_SHA" >/dev/null 2>&1 || true
                docker image prune -f >/dev/null || true
                # This build's login only (unset if Prepare failed before it).
                if [ -n "${DOCKER_CONFIG:-}" ]; then rm -rf "$DOCKER_CONFIG"; fi
            '''
        }
        success {
            script {
                if (env.DEPLOY == 'true') {
                    echo "Deployed ${env.IMAGE}:${env.GIT_SHA} to ${env.NAMESPACE}/${env.DEPLOYMENT}; :production promoted."
                } else {
                    echo "Built and pushed ${env.IMAGE}:${env.GIT_SHA} (branch '${env.BRANCH}' does not deploy)."
                }
            }
        }
        failure {
            echo 'Failed. A failed test or build deploys nothing; a crashed rollout or failed version check was rolled back (migrations stay).'
        }
    }
}
