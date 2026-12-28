#!/usr/bin/env bash
# Ephemeral EC2 benchmark: Hekatekey vs Keycloak. See README.md.
#
#   ./bench.sh run [--targets hekatekey,keycloak,hekatekey-mldsa] [--ref <git ref>] [--on-demand]
#   ./bench.sh destroy
#   ./bench.sh report results/<run-id>
#
# run: builds the Hekatekey image from <ref> of this repository,
# uploads it, deploys the stacks, runs each target in turn on the same target
# host, collects the results to S3 and ./results/<run-id>, writes the report,
# and ALWAYS destroys the run stack on exit (success, failure or Ctrl-C).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export AWS_PROFILE=${AWS_PROFILE:-hekatekey}
export AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1
ROOT="$(cd "$HERE/../.." && pwd)"
KEYCLOAK_VERSION=${KEYCLOAK_VERSION:-26.8.4}
RUN_STACK=HekatekeyBenchRun
ACCOUNT_STACK=HekatekeyBenchAccount
CDK="npx --no-install cdk"
PQC_SCENARIOS="jwks client_credentials introspection refresh userinfo authcode"

log() { printf '\n[%s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }

budget_email() {
  if [ -n "${BUDGET_EMAIL:-}" ]; then echo "$BUDGET_EMAIL"; return; fi
  # The SSO session name is the operator's address; nothing is committed.
  aws sts get-caller-identity --query UserId --output text | cut -d: -f2
}

output() { # stack key
  aws cloudformation describe-stacks --stack-name "$1" \
    --query "Stacks[0].Outputs[?OutputKey=='$2'].OutputValue" --output text
}

# Run a command on an instance through SSM and wait for it. Prints its output.
ssm_exec() { # instance timeout-seconds shell-script
  local instance=$1 timeout=$2 script=$3
  local params id status lost=0 error deadline
  params=$(python3 -c 'import json,sys;print(json.dumps({"commands":[sys.argv[1]],"executionTimeout":[sys.argv[2]]}))' "$script" "$timeout")
  id=$(aws ssm send-command --instance-ids "$instance" --document-name AWS-RunShellScript \
    --timeout-seconds 600 --parameters "$params" --query Command.CommandId --output text)
  # 600 s to start (above), the script's own time, and a margin.
  deadline=$((SECONDS + 600 + timeout + 60))
  while true; do
    sleep 5
    if status=$(aws ssm get-command-invocation --command-id "$id" --instance-id "$instance" \
      --query Status --output text 2>/dev/null); then
      lost=0
    else
      # Not known yet just after it was sent; later the session has expired
      # or the network is down. Two minutes of it end the run.
      status=Unknown; lost=$((lost + 1))
      if [ "$lost" -ge 24 ]; then
        error=$(aws ssm get-command-invocation --command-id "$id" --instance-id "$instance" --query Status 2>&1 || true)
        log "lost track of the command on $instance: $error"; return 1
      fi
    fi
    case "$status" in Unknown|Pending|InProgress|Delayed) ;; *) break ;; esac
    if [ "$SECONDS" -ge "$deadline" ]; then log "SSM command still $status on $instance: giving up"; return 1; fi
  done
  aws ssm get-command-invocation --command-id "$id" --instance-id "$instance" \
    --query '[StandardOutputContent,StandardErrorContent]' --output text | sed 's/^/    /' >&2
  [ "$status" = Success ] || { log "SSM command failed ($status) on $instance"; return 1; }
}

ssm_env_prefix() {
  local prefix
  printf -v prefix 'export RUN_ID=%q BUCKET=%q AWS_DEFAULT_REGION=%q KEYCLOAK_VERSION=%q' \
    "$RUN_ID" "$BUCKET" "$AWS_REGION" "$KEYCLOAK_VERSION"
  if [ -n "${SSM_SCENARIOS:-}" ]; then
    local qscen
    printf -v qscen ' SCENARIOS=%q' "$SSM_SCENARIOS"
    prefix+="$qscen"
  fi
  printf '%s' "$prefix"
}

ssm() { # instance timeout-seconds argv...
  local instance=$1 timeout=$2; shift 2
  local cmd="" arg qarg
  for arg in "$@"; do
    printf -v qarg ' %q' "$arg"
    cmd+="$qarg"
  done
  ssm_exec "$instance" "$timeout" "$(ssm_env_prefix);${cmd}"
}

wait_ssm() { # instance
  local i
  for i in $(seq 120); do
    [ "$(aws ssm describe-instance-information --filters "Key=InstanceIds,Values=$1" \
      --query 'InstanceInformationList[0].PingStatus' --output text 2>/dev/null)" = Online ] && return 0
    sleep 5
  done
  log "instance $1 never came online in SSM"; return 1
}

deploy_account() {
  log "deploying $ACCOUNT_STACK (results bucket, budget)"
  (cd "$HERE" && $CDK deploy "$ACCOUNT_STACK" --require-approval never -c budgetEmail="$(budget_email)" >&2)
  BUCKET=$(output "$ACCOUNT_STACK" BucketName)
}

# The status of the run stack: "gone" only when CloudFormation says that it
# does not exist, "unknown" and why when it cannot be asked.
run_stack_status() {
  local answer
  if answer=$(aws cloudformation describe-stacks --stack-name "$RUN_STACK" \
    --query 'Stacks[0].StackStatus' --output text 2>&1); then
    echo "$answer"
  elif [[ "$answer" == *ValidationError*"does not exist"* ]]; then
    echo gone
  else
    echo "unknown: $answer"
  fi
}

# Fails unless the stack is known to be gone.
destroy() {
  local status
  log "destroying $RUN_STACK"
  (cd "$HERE" && $CDK destroy "$RUN_STACK" --force -c budgetEmail="$(budget_email)" >&2) || true
  if [ "$(run_stack_status)" != gone ]; then
    aws cloudformation delete-stack --stack-name "$RUN_STACK" \
      && aws cloudformation wait stack-delete-complete --stack-name "$RUN_STACK" || true
  fi
  if [ -n "${BUCKET:-}" ] && [ -n "${RUN_ID:-}" ]; then
    aws s3 rm --recursive --only-show-errors "s3://$BUCKET/runtime/$RUN_ID/" || true
    aws s3 rm --recursive --only-show-errors "s3://$BUCKET/artifacts/$RUN_ID/" || true
  fi
  status=$(run_stack_status)
  if [ "$status" = gone ]; then log "$RUN_STACK is gone"; return 0; fi
  log "WARNING: $RUN_STACK may still be running and billing ($status)"
  echo "    sign in to AWS again and run: $HERE/bench.sh destroy" >&2
  return 1
}

# On every exit of a run: nothing interrupts the teardown, and a run whose
# hosts may still be there has failed.
finish() {
  local code=$?
  trap '' INT TERM HUP PIPE
  # Ctrl-C also ends the `tee` this may be piped to: nobody reads any more.
  if ! { printf '\n' >&3; } 3>&2 2>/dev/null || ! printf '\n' 2>/dev/null; then
    exec >>"$HERE/teardown.log" 2>&1
  fi
  destroy || code=1
  exit "$code"
}

build_hekatekey() { # ref
  local work="$HERE/.work/$RUN_ID" sha
  sha=$(git -C "$ROOT" rev-parse --verify "$1^{commit}")
  log "building Hekatekey $1 ($sha) for linux/arm64"
  rm -rf "$work"; mkdir -p "$work/src"
  git -C "$ROOT" archive "$sha" | tar -x -C "$work/src"
  docker build -q --platform linux/arm64 -t "hekatekey-bench:${sha:0:12}" "$work/src" >&2
  docker save "hekatekey-bench:${sha:0:12}" | gzip -1 >"$work/hekatekey-image.tar.gz"
  COPYFILE_DISABLE=1 tar --no-xattrs -czf "$work/harness.tgz" -C "$ROOT/bench" k6 keycloak setup.py aws/remote
  aws s3 cp --only-show-errors "$work/hekatekey-image.tar.gz" "s3://$BUCKET/artifacts/$RUN_ID/hekatekey-image.tar.gz"
  aws s3 cp --only-show-errors "$work/harness.tgz" "s3://$BUCKET/artifacts/$RUN_ID/harness.tgz"
  echo "$sha" >"$work/hekatekey-sha"
}

run_target() { # name
  local name=$1 target=hekatekey alg=ES256 scen=""
  case "$name" in
    keycloak) target=keycloak ;;
    hekatekey-mldsa) alg=ML-DSA-65; scen=$PQC_SCENARIOS ;;
  esac
  log "== $name: up, setup"
  ssm "$TARGET_ID" 900 /opt/bench/aws/remote/target.sh up "$name" "$target" "$alg"
  ssm "$TARGET_ID" 600 /opt/bench/aws/remote/target.sh setup "$name" "$target"
  if [ "$name" != hekatekey-mldsa ]; then
    log "== $name: cold start x5"
    ssm "$TARGET_ID" 1800 /opt/bench/aws/remote/target.sh coldstart "$name" "$target" 5
  fi
  log "== $name: load"
  ssm "$TARGET_ID" 300 /opt/bench/aws/remote/target.sh sample-start "$name"
  SSM_SCENARIOS="$scen" ssm "$LOADGEN_ID" 3600 /opt/bench/aws/remote/loadgen.sh load "$name" "$TARGET_IP"
  ssm "$TARGET_ID" 300 /opt/bench/aws/remote/target.sh sample-stop "$name"
  ssm "$TARGET_ID" 300 /opt/bench/aws/remote/target.sh collect "$name"
  ssm "$TARGET_ID" 300 /opt/bench/aws/remote/target.sh down
}

run() {
  local targets="hekatekey,keycloak,hekatekey-mldsa" ref=HEAD spot=true
  while [ $# -gt 0 ]; do
    case "$1" in
      --targets) targets=$2; shift 2 ;;
      --ref) ref=$2; shift 2 ;;
      --on-demand) spot=false; shift ;;
      *) echo "unknown option $1" >&2; exit 64 ;;
    esac
  done
  RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$(git -C "$ROOT" rev-parse --short=8 "$ref^{commit}")"
  SSM_SCENARIOS=""
  log "run $RUN_ID: targets $targets, ref $ref, spot $spot"
  deploy_account
  trap finish EXIT
  trap 'exit 130' INT TERM HUP
  build_hekatekey "$ref"
  log "deploying $RUN_STACK"
  if ! (cd "$HERE" && $CDK deploy "$RUN_STACK" --require-approval never -c budgetEmail="$(budget_email)" -c spot="$spot" >&2); then
    [ "$spot" = true ] || return 1
    # New accounts often get "Max spot instance count exceeded" whatever the quota says.
    log "Spot launch failed; deleting the stack and retrying on demand"
    aws cloudformation delete-stack --stack-name "$RUN_STACK"
    aws cloudformation wait stack-delete-complete --stack-name "$RUN_STACK"
    (cd "$HERE" && $CDK deploy "$RUN_STACK" --require-approval never -c budgetEmail="$(budget_email)" -c spot=false >&2)
  fi
  TARGET_ID=$(output "$RUN_STACK" TargetId); LOADGEN_ID=$(output "$RUN_STACK" LoadgenId)
  TARGET_IP=$(output "$RUN_STACK" TargetIp)
  wait_ssm "$TARGET_ID"; wait_ssm "$LOADGEN_ID"
  local fetch="mkdir -p /opt/bench && aws s3 cp --only-show-errors \"s3://\$BUCKET/artifacts/\$RUN_ID/harness.tgz\" /tmp/harness.tgz && tar -xzf /tmp/harness.tgz -C /opt/bench"
  log "bootstrapping hosts"
  ssm_exec "$TARGET_ID" 1800 "$(ssm_env_prefix); $fetch && /opt/bench/aws/remote/target.sh bootstrap"
  ssm_exec "$LOADGEN_ID" 900 "$(ssm_env_prefix); $fetch && /opt/bench/aws/remote/loadgen.sh bootstrap"
  for name in ${targets//,/ }; do run_target "$name"; done

  local out="$HERE/results/$RUN_ID"
  mkdir -p "$out"
  aws s3 cp --recursive --only-show-errors "s3://$BUCKET/results/$RUN_ID/" "$out/"
  {
    echo "# Run $RUN_ID"
    echo
    echo "Hekatekey \`$(cat "$HERE/.work/$RUN_ID/hekatekey-sha")\` ($ref), Keycloak $KEYCLOAK_VERSION, us-east-1, target $(aws ec2 describe-instances --instance-ids "$TARGET_ID" --query 'Reservations[0].Instances[0].[InstanceType,InstanceLifecycle]' --output text | tr '\t' ' '), load generator $(aws ec2 describe-instances --instance-ids "$LOADGEN_ID" --query 'Reservations[0].Instances[0].[InstanceType,InstanceLifecycle]' --output text | tr '\t' ' ')."
    echo
    python3 "$ROOT/bench/report.py" "$out"
  } >"$out/report.md"
  aws s3 cp --only-show-errors "$out/report.md" "s3://$BUCKET/results/$RUN_ID/report.md"
  rm -rf "$HERE/.work/$RUN_ID"
  log "report: $out/report.md"
}

cmd=${1:-}; shift || true
case "$cmd" in
  run) run "$@" ;;
  destroy) BUCKET=$(output "$ACCOUNT_STACK" BucketName 2>/dev/null || true); destroy ;;
  report) python3 "$ROOT/bench/report.py" "$1" ;;
  *) sed -n '2,12p' "$0"; exit 64 ;;
esac
