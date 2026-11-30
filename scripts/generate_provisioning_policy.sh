#!/bin/bash
set -euo pipefail
TASK_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
POLICY_ARGS=("$TASK_ROOT/cloud/provisioning/handler.py" --service-hints secretsmanager --pretty)
if [[ "${AWS_ACCOUNT_ID:-}" =~ ^[0-9]{12}$ ]]; then
    POLICY_ARGS+=(--account "$AWS_ACCOUNT_ID")
fi
POLICY_REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-}}"
if [[ -n "$POLICY_REGION" ]]; then
    POLICY_ARGS+=(--region "$POLICY_REGION")
fi
DISABLE_IAM_POLICY_AUTOPILOT_TELEMETRY=true uvx iam-policy-autopilot@latest generate-policies "${POLICY_ARGS[@]}"
