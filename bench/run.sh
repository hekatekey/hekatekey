#!/usr/bin/env bash
# Hekatekey vs Keycloak benchmark harness. See bench/README.md.
#
#   bench/run.sh build            build the Hekatekey and Keycloak images
#   bench/run.sh up   <target>    start <target> (hekatekey|keycloak) and its Postgres
#   bench/run.sh setup <target>   configure the realm/organization, client and user
#   bench/run.sh load <target>    run every scenario at every concurrency level
#   bench/run.sh coldstart <target> [runs]  restart the server N times, time until discovery answers
#   bench/run.sh down [target]    remove the containers (and the network)
#   bench/run.sh all              build, then up/setup/coldstart/load/down for both targets
#
# Every server container and its database get the same CPU and memory limits
# (BENCH_CPUS, BENCH_MEMORY); the load generator runs in its own container on
# the same Docker network with LOADGEN_CPUS.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
OUT="${BENCH_OUT:-$HERE/out}"
# Results go to $OUT/$RESULTS (one directory per run, e.g. RESULTS=results/baseline).
RESULTS="${RESULTS:-results}"
NET=wsbench
PG_IMAGE="${PG_IMAGE:-postgres:17-alpine}"
K6_IMAGE="${K6_IMAGE:-grafana/k6:latest}"
HEKATEKEY_IMAGE="${HEKATEKEY_IMAGE:-hekatekey-bench}"
KEYCLOAK_IMAGE="${KEYCLOAK_IMAGE:-quay.io/keycloak/keycloak:latest}"
BENCH_CPUS="${BENCH_CPUS:-2}"
BENCH_MEMORY="${BENCH_MEMORY:-2g}"
PG_CPUS="${PG_CPUS:-2}"
PG_MEMORY="${PG_MEMORY:-1g}"
LOADGEN_CPUS="${LOADGEN_CPUS:-4}"
HEKATEKEY_PORT="${HEKATEKEY_PORT:-18085}"
KEYCLOAK_PORT="${KEYCLOAK_PORT:-18084}"
SCENARIOS="${SCENARIOS:-discovery jwks client_credentials introspection refresh userinfo authcode bad_secret}"
LEVELS="${LEVELS:-1 16 64}"
DURATION="${DURATION:-20s}"
WARMUP="${WARMUP:-10s}"

mkdir -p "$OUT"

port_of() { [ "$1" = hekatekey ] && echo "$HEKATEKEY_PORT" || echo "$KEYCLOAK_PORT"; }
discovery_url() {
  if [ "$1" = hekatekey ]; then
    echo "http://127.0.0.1:$HEKATEKEY_PORT/.well-known/openid-configuration"
  else
    echo "http://127.0.0.1:$KEYCLOAK_PORT/realms/bench/.well-known/openid-configuration"
  fi
}

wait_http() { # url timeout_seconds
  local url=$1 limit=${2:-180} start
  start=$(date +%s)
  until curl -fsS -o /dev/null "$url" 2>/dev/null; do
    if (( $(date +%s) - start > limit )); then echo "timeout waiting for $url" >&2; return 1; fi
    sleep 0.05
  done
}

build() {
  docker build -t "$HEKATEKEY_IMAGE" "$ROOT"
  docker build --build-arg KEYCLOAK_IMAGE="$KEYCLOAK_IMAGE" -t hekatekey-bench-keycloak "$HERE/keycloak"
  docker pull -q "$PG_IMAGE" >/dev/null
  docker pull -q "$K6_IMAGE" >/dev/null
}

postgres_up() { # target
  docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null
  docker run -d --name "wsbench-pg-$1" --network "$NET" --cpus "$PG_CPUS" --memory "$PG_MEMORY" \
    -e POSTGRES_PASSWORD=bench -e POSTGRES_DB=bench "$PG_IMAGE" \
    -c max_connections=200 -c shared_buffers=256MB >/dev/null
  until docker exec "wsbench-pg-$1" pg_isready -U postgres -d bench >/dev/null 2>&1; do sleep 0.2; done
  sleep 1
}

hekatekey_run() {
  docker run -d --name wsbench-hekatekey --network "$NET" --cpus "$BENCH_CPUS" --memory "$BENCH_MEMORY" \
    -p "127.0.0.1:$HEKATEKEY_PORT:8080" -v "$OUT/hekatekey:/etc/hekatekey:ro" "$HEKATEKEY_IMAGE" \
    serve --database-url postgres://postgres:bench@wsbench-pg-hekatekey:5432/bench \
    --bind 0.0.0.0:8080 --unseal-passphrase-file /etc/hekatekey/passphrase \
    ${HEKATEKEY_SERVE_ARGS:-} >/dev/null
}

keycloak_run() {
  docker run -d --name wsbench-keycloak --network "$NET" --cpus "$BENCH_CPUS" --memory "$BENCH_MEMORY" \
    -p "127.0.0.1:$KEYCLOAK_PORT:8080" \
    -e KC_DB_URL=jdbc:postgresql://wsbench-pg-keycloak:5432/bench -e KC_DB_USERNAME=postgres \
    -e KC_DB_PASSWORD=bench -e KC_HTTP_ENABLED=true -e KC_HOSTNAME_STRICT=false \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
    hekatekey-bench-keycloak start --optimized >/dev/null
}

up() {
  local target=$1
  postgres_up "$target"
  if [ "$target" = hekatekey ]; then
    mkdir -p "$OUT/hekatekey"
    printf 'bench unseal passphrase 1\n' >"$OUT/hekatekey/passphrase"
    printf 'bench operator password 1\n' >"$OUT/hekatekey/password"
    cat >"$OUT/hekatekey/seed.toml" <<EOF
unseal_passphrase_file = "/etc/hekatekey/passphrase"

[operator]
email = "bench@example.com"
password_file = "/etc/hekatekey/password"

[organization]
name = "Bench"

[settings]
issuer = "http://127.0.0.1:8080"
secureCookies = false

[settings.tokens]
signingAlgorithm = "${HEKATEKEY_SIGNING_ALG:-ES256}"
accessTokenTtlSeconds = 3600

[settings.rateLimit]
maxRequests = 100000
windowSeconds = 1

[settings.oauthRateLimit]
maxRequests = 1000000
windowSeconds = 1
EOF
    chmod 0644 "$OUT"/hekatekey/*
    docker run --rm --network "$NET" -v "$OUT/hekatekey:/etc/hekatekey:ro" "$HEKATEKEY_IMAGE" \
      init --database-url postgres://postgres:bench@wsbench-pg-hekatekey:5432/bench \
      --seed /etc/hekatekey/seed.toml >/dev/null
    hekatekey_run
  else
    keycloak_run
  fi
  if [ "$target" = hekatekey ]; then wait_http "http://127.0.0.1:$HEKATEKEY_PORT/readyz"; else
    wait_http "http://127.0.0.1:$KEYCLOAK_PORT/realms/master/.well-known/openid-configuration" 300; fi
  echo "$target up"
}

setup() {
  python3 "$HERE/setup.py" "$1" --base "http://127.0.0.1:$(port_of "$1")" --out "$OUT/$1.json"
}

stats_sampler() { # container file  -> runs until killed
  while true; do
    docker stats --no-stream --format '{{.CPUPerc}} {{.MemUsage}}' "$1" >>"$2" 2>/dev/null || true
  done
}

k6_run() { # target scenario vus duration summary_file
  docker run --rm --network "container:wsbench-$1" --cpus "$LOADGEN_CPUS" -v "$HERE/k6:/scripts:ro" -v "$OUT:/out" \
    -e TARGET="$1" -e CONFIG="/out/$1.json" -e VUS="$3" -e DURATION="$4" \
    "$K6_IMAGE" run --quiet --no-color --summary-trend-stats 'avg,min,med,p(95),p(99),max' \
    --summary-export "$5" "/scripts/$2.js" >/dev/null
}

ensure_running() { # target result_prefix: restart a server that died, and say so
  local state
  state=$(docker inspect "wsbench-$1" --format '{{.State.Status}} oom={{.State.OOMKilled}} exit={{.State.ExitCode}}')
  case "$state" in running*) return 0 ;; esac
  echo "$1 died during $(basename "$2"): $state" | tee "$2.crashed"
  docker rm "wsbench-$1" >/dev/null
  if [ "$1" = hekatekey ]; then hekatekey_run; else keycloak_run; fi
  wait_http "$(discovery_url "$1")" 300
}

load() {
  local target=$1 container="wsbench-$1" dir="$OUT/$RESULTS/$1"
  mkdir -p "$dir"
  docker stats --no-stream --format '{{.MemUsage}}' "$container" >"$dir/idle-memory.txt"
  for scenario in $SCENARIOS; do
    for vus in $LEVELS; do
      echo "$target $scenario vus=$vus"
      ensure_running "$target" "$dir/$scenario-$vus-warmup"
      k6_run "$target" "$scenario" "$vus" "$WARMUP" "/out/$RESULTS/$1/warmup.json" || true
      ensure_running "$target" "$dir/$scenario-$vus-warmup"
      : >"$dir/$scenario-$vus.stats"
      stats_sampler "$container" "$dir/$scenario-$vus.stats" &
      local sampler=$!
      k6_run "$target" "$scenario" "$vus" "$DURATION" "/out/$RESULTS/$1/$scenario-$vus.json" || true
      kill "$sampler" 2>/dev/null; wait "$sampler" 2>/dev/null || true
      ensure_running "$target" "$dir/$scenario-$vus"
    done
  done
  docker stats --no-stream --format '{{.MemUsage}}' "$container" >"$dir/steady-memory.txt"
  rm -f "$dir/warmup.json"
}

coldstart() { # target runs
  local target=$1 runs=${2:-5} dir="$OUT/$RESULTS/$1" url
  mkdir -p "$dir"
  url=$(discovery_url "$target")
  : >"$dir/coldstart.txt"
  for _ in $(seq "$runs"); do
    docker rm -f "wsbench-$target" >/dev/null
    local start end
    start=$(python3 -c 'import time;print(time.time())')
    if [ "$target" = hekatekey ]; then hekatekey_run; else keycloak_run; fi
    wait_http "$url" 300
    end=$(python3 -c 'import time;print(time.time())')
    python3 -c "print(round($end-$start,3))" >>"$dir/coldstart.txt"
    sleep 2
    docker stats --no-stream --format '{{.MemUsage}}' "wsbench-$target" >>"$dir/coldstart-memory.txt"
  done
  cat "$dir/coldstart.txt"
}

down() {
  local targets=${1:-hekatekey keycloak}
  for t in $targets; do docker rm -f "wsbench-$t" "wsbench-pg-$t" >/dev/null 2>&1 || true; done
  if [ -z "${1:-}" ]; then docker network rm "$NET" >/dev/null 2>&1 || true; fi
}

all() {
  build
  for t in hekatekey keycloak; do
    down "$t"; up "$t"; setup "$t"; coldstart "$t" 5; load "$t"; down "$t"
  done
  down
  python3 "$HERE/report.py" "$OUT/$RESULTS"
}

cmd=${1:-}; shift || true
case "$cmd" in
  build|up|setup|load|coldstart|down|all) "$cmd" "$@" ;;
  *) sed -n '2,13p' "$0"; exit 64 ;;
esac
