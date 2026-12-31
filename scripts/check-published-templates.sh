#!/usr/bin/env bash
# Every CloudFormation template this build links customers to must be the file
# the build embeds, byte for byte (line endings aside). A template changed in
# code without being published -- or published without the version the code
# names -- launches a stack the backend does not expect: the enforcement v2 file
# stayed at its 13 Oct content for a month after the code gained workload
# containment (republished 2026-12-08).
#
# Read-only: it fetches the public objects and compares them. Publishing stays
# a person's step; a failure prints the command.
#
#   AUTHSEC_AWS_TEMPLATE_BASE_URL  the bucket's base URL (default: production's)
set -euo pipefail

cd "$(dirname "$0")/.."
BASE="${AUTHSEC_AWS_TEMPLATE_BASE_URL:-https://authsec-prod-templates-320558223856.s3.us-east-1.amazonaws.com}"
DIR=internal/awsdiscovery

# The version a Go constant names, e.g. version onboarding.go TemplateVersion.
version() {
	local file=$1 name=$2 v
	v=$(sed -n "s/^const $name = \"\([0-9-]*\)\".*/\1/p" "$DIR/$file")
	if [ -z "$v" ]; then
		echo "cannot read $name from $DIR/$file" >&2
		exit 2
	fi
	echo "$v"
}

discovery=$(version onboarding.go TemplateVersion)
stream=$(version agent_runtime_embed.go AgentEventStreamTemplateVersion)
enforcement=$(version enforcement.go EnforcementTemplateVersion)
enforcement_v2=$(version enforcement.go EnforcementTemplateVersionV2)
remediation=$(version remediation.go RemediationTemplateVersion)
integration=$(version integration_template.go IntegrationTemplateVersion)
components=$(version component_templates.go ComponentTemplateVersion)

# path under the bucket : file in $DIR
pairs=(
	"aws/$discovery/authsec-aws-discovery-role.yaml:authsec-aws-discovery-role.yaml"
	"aws/agent-runtime/$stream/authsec-agent-event-stream.yaml:authsec-agent-event-stream.yaml"
	"aws/agent-runtime/$stream/authsec-agent-event-stream-stackset.yaml:authsec-agent-event-stream-stackset.yaml"
	"aws/enforcement/$enforcement/authsec-aws-enforcement-role.yaml:authsec-aws-enforcement-role.yaml"
	"aws/enforcement/$enforcement_v2/authsec-aws-enforcement-role-v2.yaml:authsec-aws-enforcement-role-v2.yaml"
	"aws/remediation/$remediation/authsec-aws-remediation-role.yaml:authsec-aws-remediation-role.yaml"
	# The AuthSec integration stack (parent). Its nested stacks are the
	# objects above, at the versions the parent's TemplateURLs name.
	"aws/integration/$integration/authsec-aws-integration.yaml:authsec-aws-integration.yaml"
	# Complete setup's component stacks (P3): trail-only and detector-only.
	"aws/components/$components/authsec-aws-trail.yaml:authsec-aws-trail.yaml"
	"aws/components/$components/authsec-aws-guardduty.yaml:authsec-aws-guardduty.yaml"
)

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failed=0
for pair in "${pairs[@]}"; do
	key=${pair%%:*}
	file=${pair#*:}
	code=$(curl -sS -o "$tmp/published" -w '%{http_code}' "$BASE/$key" || echo 000)
	if [ "$code" != 200 ]; then
		echo "NOT PUBLISHED ($code): $key"
		echo "  aws s3 cp $DIR/$file s3://<templates bucket>/$key --content-type application/yaml"
		failed=1
		continue
	fi
	if ! diff -q <(tr -d '\r' <"$tmp/published") <(tr -d '\r' <"$DIR/$file") >/dev/null; then
		echo "STALE: $key differs from $DIR/$file"
		echo "  aws s3 cp $DIR/$file s3://<templates bucket>/$key --content-type application/yaml"
		failed=1
		continue
	fi
	echo "ok: $key"
done
exit $failed
