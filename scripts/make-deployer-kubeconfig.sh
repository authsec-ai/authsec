#!/usr/bin/env bash
# Mint the kubeconfig for Jenkins' `k3s-config` credential (a "Secret file"),
# which the Jenkinsfiles of this repo, the IGA console and open-agent-identity
# use to deploy.
#
# Run this on a machine with cluster-admin, AFTER:
#   kubectl apply -f deploy/jenkins-deployer-rbac.yaml
#
# It prints the kubeconfig. Write it to a private file, upload that file as the
# `k3s-config` credential in Jenkins, then delete it -- do not paste it into a
# chat or a commit:
#
#   (umask 077; ./scripts/make-deployer-kubeconfig.sh > jenkins-deployer.kubeconfig)
#
# WHY NOT /etc/rancher/k3s/k3s.yaml: that file is cluster-admin, which a build
# server does not need. This produces a credential scoped to replacing the
# image of a Deployment in authsec-prod and taking the pre-migration backup.
# The default server is the in-cluster API address, because Jenkins runs in
# the cluster (namespace jenkins).
set -euo pipefail

SERVER="${SERVER:-https://kubernetes.default.svc}"
NAMESPACE="${NAMESPACE:-authsec-prod}"
SA="${SA:-jenkins-deployer}"
SECRET="${SECRET:-jenkins-deployer-token}"

# Point this at a wrapper if kubectl is not on PATH, e.g.
#   KUBECTL=~/.claude/authsec-k3s/kubectl ./scripts/make-deployer-kubeconfig.sh
#
# Use this rather than adding the wrapper's directory to PATH. That directory
# can hold a script named `ssh`, and putting it on PATH makes the wrapper
# resolve `ssh` to ITSELF -- it recurses, appending its own arguments each
# time, and hangs having built a multi-megabyte command line.
KUBECTL="${KUBECTL:-kubectl}"

need() { command -v "$1" >/dev/null || { echo "missing: $1" >&2; exit 1; }; }
command -v "$KUBECTL" >/dev/null || { echo "missing: $KUBECTL" >&2; exit 1; }
need base64

# Read the Secret as YAML and pick the fields out locally.
#
# NOT jsonpath: this may be driven through a wrapper that shells out over ssh
# as `kubectl $*`, which loses the quoting around '{.data.token}' and lets the
# REMOTE shell brace-expand it. That fails confusingly or hangs. YAML has no
# characters a shell wants to touch.
secret_yaml="$("$KUBECTL" get secret "$SECRET" -n "$NAMESPACE" -o yaml)"
field() { printf '%s\n' "$secret_yaml" | awk -v k="$1:" '$1 == k { print $2; exit }'; }

token="$(field token | base64 -d)"
ca="$(field ca.crt)"

if [ -z "$token" ] || [ -z "$ca" ]; then
    echo "token or CA empty -- has deploy/jenkins-deployer-rbac.yaml been applied?" >&2
    exit 1
fi

# Fail loudly rather than emitting a kubeconfig that cannot deploy. A silently
# under-privileged credential turns into a red deploy at the worst moment.
if ! "$KUBECTL" auth can-i patch deployments \
        -n "$NAMESPACE" \
        --as="system:serviceaccount:${NAMESPACE}:${SA}" >/dev/null; then
    echo "$SA cannot patch deployments in $NAMESPACE -- check the RoleBinding" >&2
    exit 1
fi

cat <<YAML
apiVersion: v1
kind: Config
clusters:
  - name: authsec
    cluster:
      server: ${SERVER}
      certificate-authority-data: ${ca}
contexts:
  - name: deployer
    context:
      cluster: authsec
      namespace: ${NAMESPACE}
      user: ${SA}
current-context: deployer
users:
  - name: ${SA}
    user:
      token: ${token}
YAML
