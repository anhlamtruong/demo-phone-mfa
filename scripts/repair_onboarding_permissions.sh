#!/bin/bash
# Owner-invoked repair for stale ad-hoc build permission records.
set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo 'Usage: repair_onboarding_permissions.sh APP_PATH EXPECTED_BINARY_SHA256 [--dry-run]' >&2
  exit 2
fi
task_app_path="$1"
task_expected_hash="$2"
task_mode="${3:-}"
if [[ "$task_app_path" != /*.app || ! "$task_expected_hash" =~ ^[0-9a-f]{64}$ || ( -n "$task_mode" && "$task_mode" != --dry-run ) ]]; then
  echo 'Invalid repair target.' >&2
  exit 2
fi
task_executable="$task_app_path/Contents/MacOS/MFADemo"
task_bundle_id=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$task_app_path/Contents/Info.plist")
if [[ "$task_bundle_id" != com.demo.mfa.onboarding ]]; then
  echo 'This helper only repairs MFA Onboarding.' >&2
  exit 2
fi
task_actual_hash=$(/usr/bin/shasum -a 256 "$task_executable" | /usr/bin/awk '{print $1}')
if [[ "$task_actual_hash" != "$task_expected_hash" ]]; then
  echo 'The selected build has changed. Ask for an updated repair file.' >&2
  exit 2
fi
task_uid=$(/usr/bin/id -u)
task_pids=''
while read -r row_uid row_pid row_command; do
  if [[ "$row_uid" == "$task_uid" && "$row_command" == "$task_executable" && "$row_pid" =~ ^[0-9]+$ ]]; then
    task_pids="$task_pids $row_pid"
  fi
done < <(/bin/ps -axo uid=,pid=,comm=)
if [[ "$task_mode" == --dry-run ]]; then
  echo 'Verified target: com.demo.mfa.onboarding'
  echo "Matching target process IDs:${task_pids:- none}"
  echo 'Would quit only this exact build, reset its Accessibility and ScreenCapture decisions, then reopen it.'
  exit 0
fi

echo 'Repairing only MFA Onboarding permissions. Credentials and other apps are unchanged.'
# Intentional splitting: this list contains validated numeric process IDs only.
for task_pid in $task_pids; do
  /bin/kill -TERM "$task_pid"
done
for task_pid in $task_pids; do
  for task_attempt in {1..25}; do
    if ! /bin/kill -0 "$task_pid" 2>/dev/null; then break; fi
    /bin/sleep 0.2
  done
  if /bin/kill -0 "$task_pid" 2>/dev/null; then
    echo 'MFA Onboarding is still closing. Quit it normally, then run this file again.' >&2
    exit 1
  fi
done

/usr/bin/tccutil reset Accessibility com.demo.mfa.onboarding
/usr/bin/tccutil reset ScreenCapture com.demo.mfa.onboarding
/usr/bin/open -a "$task_app_path"
echo 'Done. In MFA Onboarding, click Grant Access and approve the two permissions in macOS.'
