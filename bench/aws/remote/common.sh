# Shared by target.sh and loadgen.sh. Expects RUN_ID, BUCKET, AWS_DEFAULT_REGION.
set -euo pipefail
: "${RUN_ID:?}" "${BUCKET:?}" "${AWS_DEFAULT_REGION:?}"
BENCH=/opt/bench
WORK=/opt/bench/work
mkdir -p "$WORK"
PG_IMAGE=${PG_IMAGE:-postgres:17-alpine}
K6_IMAGE=${K6_IMAGE:-grafana/k6:2.4.0}
KEYCLOAK_VERSION=${KEYCLOAK_VERSION:-26.8.4}

wait_docker() { until docker info >/dev/null 2>&1; do sleep 2; done; }
s3() { aws s3 "$@" --only-show-errors; }
