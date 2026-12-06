#!/usr/bin/env bash
# Creates (or updates) the S3 approval mailbox: infra/aws/approvals-mailbox.yaml.
#
#   EC528_OPERATOR_USER=<iam user> EC528_SECURITY_USER=<iam user> \
#   EC528_REVIEWER_USER=<iam user> ./infra/aws/deploy-approvals-mailbox.sh [--apply]
#
# Each EC528_*_USER is the IAM user name of the person enrolled in that role in
# config/approvers/.  EC528_MAILBOX_REQUESTERS is a comma-separated list of the
# IAM user or role ARNs that run the controller; by default, the identity that
# runs this script.  Without --apply it only prints what it would do.
#
# The stack is separate from the demo stack, so teardown.sh never deletes it.
# It costs a few cents a month at most (a handful of small JSON files, kept
# RetentionDays days).
set -euo pipefail

apply=false
case "${1:-}" in
  --apply) apply=true ;;
  '') ;;
  *) echo "usage: deploy-approvals-mailbox.sh [--apply]" >&2; exit 64 ;;
esac

command -v aws >/dev/null 2>&1 || { echo "AWS CLI is required" >&2; exit 69; }

run_aws() {
  if [ "$(uname -s)" = "Darwin" ] && command -v brew >/dev/null 2>&1; then
    expat_prefix=$(brew --prefix expat 2>/dev/null || true)
    if [ -n "$expat_prefix" ]; then
      env DYLD_LIBRARY_PATH="$expat_prefix/lib" aws "$@"
      return
    fi
  fi
  aws "$@"
}

repository=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
template="$repository/infra/aws/approvals-mailbox.yaml"
profile=${AWS_PROFILE:-ec528-deployer}
region=${AWS_REGION:-us-east-2}
stack_name=${EC528_MAILBOX_STACK:-ec528-zero-trust-approvals}
retention=${EC528_MAILBOX_RETENTION_DAYS:-7}

for variable in EC528_OPERATOR_USER EC528_SECURITY_USER EC528_REVIEWER_USER; do
  if [ -z "${!variable:-}" ]; then
    echo "set $variable to the IAM user name of that approver" >&2
    exit 64
  fi
done

requesters=${EC528_MAILBOX_REQUESTERS:-}
if [ -z "$requesters" ]; then
  caller=$(run_aws sts get-caller-identity --profile "$profile" --region "$region" --query Arn --output text)
  # An assumed-role session ARN names the role; the bucket policy needs the role.
  case "$caller" in
    arn:*:sts::*:assumed-role/*)
      partition=$(printf '%s' "$caller" | cut -d: -f2)
      account=$(printf '%s' "$caller" | cut -d: -f5)
      role=$(printf '%s' "$caller" | cut -d/ -f2)
      requesters="arn:$partition:iam::$account:role/$role"
      ;;
    *) requesters=$caller ;;
  esac
fi

echo "Stack:       $stack_name ($region, profile $profile)"
echo "Approvers:   operator=$EC528_OPERATOR_USER security=$EC528_SECURITY_USER reviewer=$EC528_REVIEWER_USER"
echo "Requesters:  $requesters"
echo "Retention:   $retention days"

if [ "$apply" != true ]; then
  echo "Dry run. Re-run with --apply to create the mailbox."
  exit 0
fi

run_aws cloudformation deploy \
  --profile "$profile" \
  --region "$region" \
  --stack-name "$stack_name" \
  --template-file "$template" \
  --no-fail-on-empty-changeset \
  --parameter-overrides \
    "OperatorUserName=$EC528_OPERATOR_USER" \
    "SecurityUserName=$EC528_SECURITY_USER" \
    "ReviewerUserName=$EC528_REVIEWER_USER" \
    "RequesterArns=$requesters" \
    "RetentionDays=$retention" \
  --tags Project=ec528-zero-trust

mailbox=$(run_aws cloudformation describe-stacks \
  --profile "$profile" \
  --region "$region" \
  --stack-name "$stack_name" \
  --query "Stacks[0].Outputs[?OutputKey=='MailboxUri'].OutputValue" \
  --output text)
echo
echo "Approval mailbox: $mailbox"
echo "Controller:  make demo3-human-approval MAILBOX=$mailbox"
echo "Approvers:   node tools/approver-console.mjs --mailbox $mailbox --profile ec528-approver"
