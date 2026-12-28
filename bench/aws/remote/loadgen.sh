#!/usr/bin/env bash
# Runs on the load-generator host (c7g.large). Invoked by bench.sh through SSM.
#
#   loadgen.sh bootstrap
#   loadgen.sh load <name> <target-ip>    every scenario x level; results -> s3 results/
#
# Environment: SCENARIOS, LEVELS, DURATION, WARMUP.
source "$(dirname "$0")/common.sh"
SCENARIOS=${SCENARIOS:-discovery jwks client_credentials introspection refresh userinfo authcode bad_secret}
LEVELS=${LEVELS:-1 16 64}
DURATION=${DURATION:-20s}
WARMUP=${WARMUP:-10s}

# Hekatekey accepts an http issuer only on a loopback host, so the load generator
# talks to 127.0.0.1:8080 and the kernel rewrites it to the target (DNAT; no
# proxy process in the path). Both targets are reached the same way.
forward() { # target-ip
  sysctl -qw net.ipv4.conf.all.route_localnet=1
  iptables -t nat -F OUTPUT; iptables -t nat -F POSTROUTING
  iptables -t nat -A OUTPUT -p tcp -d 127.0.0.1 --dport 8080 -j DNAT --to-destination "$1:8080"
  iptables -t nat -A POSTROUTING -p tcp -d "$1" --dport 8080 -j MASQUERADE
}

bootstrap() { command -v iptables >/dev/null || dnf install -y -q iptables-nft >/dev/null; wait_docker; docker pull -q "$K6_IMAGE" >/dev/null; nproc; docker run --rm "$K6_IMAGE" version; }

# A failed k6 (a crossed threshold is one) still counts if it wrote a summary.
k6_run() { # name scenario vus duration summary
  rm -f "$WORK/${5#/work/}"
  docker run --rm --network host -v "$BENCH/k6:/scripts:ro" -v "$WORK:/work" \
    -e CONFIG="/work/$1.json" -e VUS="$3" -e DURATION="$4" \
    "$K6_IMAGE" run --quiet --no-color --summary-trend-stats 'avg,min,med,p(95),p(99),max' \
    --summary-export "$5" "/scripts/$2.js" >/dev/null 2>"$WORK/k6.err" || tail -5 "$WORK/k6.err" >&2
  [ -s "$WORK/${5#/work/}" ] || { echo "k6 wrote no summary for $2 vus=$3" >&2; tail -5 "$WORK/k6.err" >&2; exit 1; }
}

load() { # name target-ip
  local name=$1 dir="$WORK/results/$1"
  rm -rf "$dir"; mkdir -p "$dir"
  chmod 0777 "$WORK" "$dir"   # k6 runs as an unprivileged uid inside its container
  s3 cp "s3://$BUCKET/runtime/$RUN_ID/$name.json" "$WORK/$name.json"
  forward "$2"
  until curl -s -o /dev/null http://127.0.0.1:8080/; do sleep 1; done
  nohup vmstat -n -t 1 >"$dir/loadgen-vmstat.log" 2>/dev/null &
  local vm=$!
  : >"$dir/runs.tsv"
  for scenario in $SCENARIOS; do
    for vus in $LEVELS; do
      k6_run "$name" "$scenario" "$vus" "$WARMUP" "/work/warmup.json"
      local start end; start=$(date +%s.%N)
      k6_run "$name" "$scenario" "$vus" "$DURATION" "/work/results/$name/$scenario-$vus.json"
      end=$(date +%s.%N)
      printf '%s\t%s\t%s\t%s\n' "$scenario" "$vus" "$start" "$end" >>"$dir/runs.tsv"
      echo "$name $scenario vus=$vus done"
    done
  done
  kill "$vm" 2>/dev/null || true
  rm -f "$WORK/warmup.json" "$WORK/$name.json"
  s3 cp --recursive "$dir" "s3://$BUCKET/results/$RUN_ID/$name/"
}

cmd=$1; shift
case "$cmd" in
  bootstrap) bootstrap ;;
  load) load "$@" ;;
  *) echo "unknown command $cmd" >&2; exit 64 ;;
esac
