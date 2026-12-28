#!/usr/bin/env bash
# Runs on the target host (c7g.xlarge). Invoked by bench.sh through SSM.
#
#   target.sh bootstrap                  docker images: hekatekey (from S3), keycloak (built), postgres
#   target.sh up <name> <target> [alg]   postgres + server; generates the secrets on this host
#   target.sh setup <name> <target>      realm/client/user; k6 config -> s3 runtime/
#   target.sh coldstart <name> <target> [runs]
#   target.sh sample-start <name> | sample-stop <name>
#   target.sh collect <name>             memory snapshots + stats -> s3 results/
#   target.sh down
#
# CPU pinning: the server gets cores 0-1 and 2 GiB, its PostgreSQL cores 2-3
# and 1 GiB, mirroring the --cpus 2 limits of bench/run.sh.
source "$(dirname "$0")/common.sh"
SERVER_CPUS=${SERVER_CPUS:-0,1}
PG_CPUS=${PG_CPUS:-2,3}
SECRETS=$WORK/secrets
NET=bench
IP=$(hostname -I | awk '{print $1}')

discovery_url() {
  if [ "$1" = hekatekey ]; then echo "http://127.0.0.1:8080/.well-known/openid-configuration"
  else echo "http://127.0.0.1:8080/realms/bench/.well-known/openid-configuration"; fi
}
wait_http() {
  local url=$1 limit=${2:-300} start; start=$(date +%s)
  until curl -fsS -o /dev/null "$url" 2>/dev/null; do
    (( $(date +%s) - start > limit )) && { echo "timeout waiting for $url" >&2; return 1; }
    sleep 0.05
  done
}
secret() { # name -> value, generated once per host, never leaves it except in runtime k6 config
  mkdir -p "$SECRETS"; chmod 700 "$SECRETS"
  [ -s "$SECRETS/$1" ] || { umask 077; openssl rand -base64 30 | tr -d '/+=\n' >"$SECRETS/$1"; }
  cat "$SECRETS/$1"
}

bootstrap() {
  wait_docker
  s3 cp "s3://$BUCKET/artifacts/$RUN_ID/hekatekey-image.tar.gz" "$WORK/hekatekey.tar.gz"
  gunzip -c "$WORK/hekatekey.tar.gz" | docker load -q
  docker tag "$(docker images --format '{{.Repository}}:{{.Tag}}' | grep '^hekatekey-bench' | head -1)" hekatekey-bench
  docker build -q --build-arg KEYCLOAK_IMAGE="quay.io/keycloak/keycloak:$KEYCLOAK_VERSION" -t bench-keycloak "$BENCH/keycloak" >/dev/null
  docker pull -q "$PG_IMAGE" >/dev/null
  nproc; free -m | head -2; docker images
}

hekatekey_run() {
  docker run -d --name bench-server --network "$NET" --cpuset-cpus "$SERVER_CPUS" --memory 2g \
    -p 8080:8080 -v "$WORK/hekatekey:/etc/hekatekey:ro" hekatekey-bench \
    serve --database-url "postgres://postgres:$(secret pg)@bench-pg:5432/bench" \
    --bind 0.0.0.0:8080 --unseal-passphrase-file /etc/hekatekey/passphrase >/dev/null
}
keycloak_run() {
  docker run -d --name bench-server --network "$NET" --cpuset-cpus "$SERVER_CPUS" --memory 2g \
    -p 8080:8080 \
    -e KC_DB_URL=jdbc:postgresql://bench-pg:5432/bench -e KC_DB_USERNAME=postgres \
    -e KC_DB_PASSWORD="$(secret pg)" -e KC_HTTP_ENABLED=true -e KC_HOSTNAME_STRICT=false \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$(secret kcadmin)" \
    bench-keycloak start --optimized >/dev/null
}
server_run() { if [ "$1" = hekatekey ]; then hekatekey_run; else keycloak_run; fi; }

up() { # name target [alg]
  local target=$2 alg=${3:-ES256}
  down
  docker network create "$NET" >/dev/null
  docker run -d --name bench-pg --network "$NET" --cpuset-cpus "$PG_CPUS" --memory 1g \
    -e POSTGRES_PASSWORD="$(secret pg)" -e POSTGRES_DB=bench "$PG_IMAGE" \
    -c max_connections=200 -c shared_buffers=256MB >/dev/null
  until docker exec bench-pg pg_isready -U postgres -d bench >/dev/null 2>&1; do sleep 0.2; done
  sleep 1
  if [ "$target" = hekatekey ]; then
    rm -rf "$WORK/hekatekey"; mkdir -p "$WORK/hekatekey"
    secret unseal >"$WORK/hekatekey/passphrase"
    secret user >"$WORK/hekatekey/password"
    cat >"$WORK/hekatekey/seed.toml" <<SEED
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
signingAlgorithm = "$alg"
accessTokenTtlSeconds = 3600

[settings.rateLimit]
maxRequests = 100000
windowSeconds = 1

[settings.oauthRateLimit]
maxRequests = 1000000
windowSeconds = 1
SEED
    # The container runs as uid 10001; the files stay on this host only.
    chown -R 10001 "$WORK/hekatekey"; chmod 0500 "$WORK/hekatekey"; chmod 0400 "$WORK"/hekatekey/*
    docker run --rm --network "$NET" -v "$WORK/hekatekey:/etc/hekatekey:ro" hekatekey-bench \
      init --database-url "postgres://postgres:$(secret pg)@bench-pg:5432/bench" \
      --seed /etc/hekatekey/seed.toml >/dev/null
    hekatekey_run
    wait_http http://127.0.0.1:8080/readyz
  else
    keycloak_run
    wait_http http://127.0.0.1:8080/realms/master/.well-known/openid-configuration 300
  fi
  echo "$1 up ($alg) at $IP"
}

setup() { # name target
  BENCH_USER_PASSWORD=$(secret user) KC_ADMIN_PASSWORD=$(secret kcadmin) \
    python3 "$BENCH/setup.py" "$2" --base http://127.0.0.1:8080 --out "$WORK/$1.json"
  s3 cp "$WORK/$1.json" "s3://$BUCKET/runtime/$RUN_ID/$1.json" --sse AES256
  rm -f "$WORK/$1.json"
}

coldstart() { # name target runs
  local dir="$WORK/results/$1" url; mkdir -p "$dir"; url=$(discovery_url "$2")
  : >"$dir/coldstart.txt"; : >"$dir/coldstart-memory.txt"
  for _ in $(seq "${3:-5}"); do
    docker rm -f bench-server >/dev/null
    local start end; start=$(date +%s.%N)
    server_run "$2"; wait_http "$url" 300
    end=$(date +%s.%N)
    python3 -c "print(round($end-$start,3))" >>"$dir/coldstart.txt"
    sleep 2
    docker stats --no-stream --format '{{.MemUsage}}' bench-server >>"$dir/coldstart-memory.txt"
  done
  cat "$dir/coldstart.txt"
}

sample_start() { # name: continuous "epoch cpu% mem" samples of the server container
  local dir="$WORK/results/$1"; mkdir -p "$dir"
  docker stats --no-stream --format '{{.MemUsage}}' bench-server >"$dir/idle-memory.txt"
  setsid nohup bash -c "while true; do printf '%s ' \$(date +%s.%N); docker stats --no-stream --format '{{.CPUPerc}} {{.MemUsage}}' bench-server || echo; done" \
    >"$dir/stats.log" 2>/dev/null &
  echo $! >"$WORK/sampler.pid"
}
sample_stop() { # name
  local dir="$WORK/results/$1"
  [ -f "$WORK/sampler.pid" ] && kill "$(cat "$WORK/sampler.pid")" 2>/dev/null || true
  rm -f "$WORK/sampler.pid"
  docker stats --no-stream --format '{{.MemUsage}}' bench-server >"$dir/steady-memory.txt" || true
  docker inspect bench-server --format 'status={{.State.Status}} oom={{.State.OOMKilled}} restarts={{.RestartCount}} started={{.State.StartedAt}}' >"$dir/server-state.txt"
  docker logs bench-server 2>&1 | grep -ciE 'panic|outofmemory|fatal' >"$dir/server-fatal-lines.txt" || true
}
collect() { s3 cp --recursive "$WORK/results/$1" "s3://$BUCKET/results/$RUN_ID/$1/"; }

down() {
  docker rm -f bench-server bench-pg >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}

cmd=$1; shift
case "$cmd" in
  bootstrap) bootstrap ;;
  up) up "$@" ;;
  setup) setup "$@" ;;
  coldstart) coldstart "$@" ;;
  sample-start) sample_start "$@" ;;
  sample-stop) sample_stop "$@" ;;
  collect) collect "$@" ;;
  down) down ;;
  *) echo "unknown command $cmd" >&2; exit 64 ;;
esac
