#!/usr/bin/env bash
# Cipher throughput benchmark (Linux: reads /proc for peak memory).
#
#   scripts/bench.sh                       # localhost, 2 GiB file, all combinations
#   scripts/bench.sh --size 512 --chunks "1M" --streams "1 4"
#   sudo scripts/bench.sh --netns 1gbit    # two network namespaces joined by a
#                                          # virtual cable capped at 1 Gbit/s
#
# For every chunk size x stream count it starts a receiver and a sender, sends a
# random file, and prints MB/s, peak memory (RSS) of each side and whether the
# SHA-256 of the received file matches. It also sends 1,000 x 100 KB files.
# Results are written to bench/results-<date>.md.
set -euo pipefail

SIZE_MB=2048
CHUNKS="256K 1M 4M"
STREAMS="1 2 4 8"
SMALL=1000
RATE=""
OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --size) SIZE_MB=$2; shift 2 ;;
    --chunks) CHUNKS=$2; shift 2 ;;
    --streams) STREAMS=$2; shift 2 ;;
    --small) SMALL=$2; shift 2 ;;
    --netns) RATE=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/cipher-bench.XXXXXX")
BIN=$WORK/cipher
OUT=${OUT:-$ROOT/bench/results-$(date +%Y-%m-%d)${RATE:+-netns-$RATE}.md}
RECV_PID=""

cleanup() {
  [ -n "$RECV_PID" ] && kill "$RECV_PID" 2>/dev/null || true
  if [ -n "$RATE" ]; then ip netns del cbenchA 2>/dev/null || true; ip netns del cbenchB 2>/dev/null || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT

# Run a command "on laptop A" (sender) or "on laptop B" (receiver).
# They exec, so when started in the background $! is the program itself.
onA() { if [ -n "$RATE" ]; then exec ip netns exec cbenchA "$@"; else exec "$@"; fi; }
onB() { if [ -n "$RATE" ]; then exec ip netns exec cbenchB "$@"; else exec "$@"; fi; }

if [ -n "$RATE" ]; then
  [ "$(id -u)" = 0 ] || { echo "--netns needs root" >&2; exit 1; }
  ip netns del cbenchA 2>/dev/null || true; ip netns del cbenchB 2>/dev/null || true
  ip netns add cbenchA; ip netns add cbenchB
  ip link add cbA type veth peer name cbB
  ip link set cbA netns cbenchA; ip link set cbB netns cbenchB
  ip -n cbenchA addr add 192.168.78.2/24 dev cbA; ip -n cbenchB addr add 192.168.78.3/24 dev cbB
  for n in cbenchA:cbA cbenchB:cbB; do
    ip -n "${n%:*}" link set lo up; ip -n "${n%:*}" link set "${n#*:}" up
    ip netns exec "${n%:*}" tc qdisc replace dev "${n#*:}" root tbf rate "$RATE" burst 1mb latency 20ms
  done
  RECV_IP=192.168.78.3
fi

echo "Building..."
(cd "$ROOT" && go build -o "$BIN" ./cmd/cipher)

echo "Generating a ${SIZE_MB} MiB random file and ${SMALL} x 100 KB files..."
mkdir -p "$WORK/src/small"
head -c "${SIZE_MB}M" /dev/urandom > "$WORK/src/big.bin"
for i in $(seq -w 1 "$SMALL"); do head -c 100000 /dev/urandom > "$WORK/src/small/f$i.bin"; done
BIG_SUM=$(sha256sum < "$WORK/src/big.bin")
SMALL_SUM=$(cd "$WORK/src" && find small -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum)

# peak_rss PID FILE: record the process's peak RSS (VmHWM, KiB) until it exits.
peak_rss() {
  local v
  while [ -r "/proc/$1/status" ]; do
    v=$(awk '/^VmHWM/ {print $2}' "/proc/$1/status" 2>/dev/null || true)
    [ -n "$v" ] && echo "$v" > "$2"
    sleep 0.1
  done
}
mib() { echo $(( ${1:-0} / 1024 )); }

# run CHUNK STREAMS WHAT: one transfer; prints a table row.
run() {
  local chunk=$1 streams=$2 what=$3 n=$RANDOM dir log link
  dir=$WORK/recv-$n; log=$WORK/recv-$n.log; mkdir -p "$dir"
  yes y 2>/dev/null | (onB "$BIN" receive --dir "$dir" --name bench-recv) > "$log" 2>&1 &
  RECV_PID=$!
  ( peak_rss "$RECV_PID" "$log.rss" ) >/dev/null 2>&1 &
  for _ in $(seq 100); do grep -q "send --link" "$log" && break; sleep 0.05; done
  if [ -n "$RATE" ]; then
    link=$(grep -o "cipher://$RECV_IP:[^']*" "$log" | head -1)
  else
    # Over localhost, dial 127.0.0.1: the link may name this machine's LAN address.
    link=$(grep -o "cipher://[^']*" "$log" | head -1 | sed -E "s,cipher://[^/?]+:([0-9]+),cipher://127.0.0.1:\\1,")
  fi
  [ -n "$link" ] || { echo "receiver did not start:"; cat "$log"; exit 1; }

  (onA "$BIN" send --link "$link" --chunk-size "$chunk" --streams "$streams" --name bench-send "$WORK/src/$what") > "$WORK/send-$n.log" 2>&1 &
  local spid=$!
  ( peak_rss "$spid" "$WORK/send-$n.rss" ) >/dev/null 2>&1 &
  wait "$spid" || true
  for _ in $(seq 600); do grep -qE "All files verified|Transfer failed|Connection refused" "$log" && break; sleep 0.05; done
  sleep 0.2
  kill "$RECV_PID" 2>/dev/null || true; wait "$RECV_PID" 2>/dev/null || true; RECV_PID=""

  local speed ok sum
  speed=$(grep -o '[0-9.]* MB/s' "$log" | tail -1 || true)
  if [ "$what" = big.bin ]; then
    sum=$(sha256sum < "$dir/big.bin" 2>/dev/null || true); [ "$sum" = "$BIG_SUM" ] && ok=yes || ok=NO
  else
    sum=$(cd "$dir" 2>/dev/null && find small -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum || true)
    [ "$sum" = "$SMALL_SUM" ] && ok=yes || ok=NO
  fi
  printf '| %s | %s | %s | %s | %s | %s | %s |\n' "$what" "$chunk" "$streams" "${speed:-failed}" \
    "$(mib "$(cat "$WORK/send-$n.rss" 2>/dev/null)")" "$(mib "$(cat "$log.rss" 2>/dev/null)")" "$ok"
  rm -rf "$dir"
}

LINK="localhost (sender and receiver share $(nproc) CPUs)"
[ -n "$RATE" ] && LINK="two network namespaces, virtual cable capped at $RATE ($(nproc) CPUs shared)"
BASE=""
if [ -n "$RATE" ] && command -v iperf3 >/dev/null; then
  ip netns exec cbenchB iperf3 -s -1 -D >/dev/null 2>&1; sleep 0.5
  BASE=$(ip netns exec cbenchA iperf3 -c "$RECV_IP" -t 5 -f m 2>/dev/null | awk '/receiver/ {print $(NF-2), $(NF-1)}' || true)
fi

{
  echo "# Cipher benchmark, $(date '+%Y-%m-%d %H:%M')"
  echo
  echo "- Link: $LINK"
  [ -n "$BASE" ] && echo "- Raw link speed (iperf3, TCP): $BASE"
  echo "- File: ${SIZE_MB} MiB random; small files: ${SMALL} x 100 KB"
  echo "- Go: $(go version | awk '{print $3}'), commit $(cd "$ROOT" && git describe --always --dirty 2>/dev/null || echo "?")"
  echo
  echo "| what | chunk | streams | speed | sender RSS MiB | receiver RSS MiB | hash OK |"
  echo "|---|---|---|---|---|---|---|"
} | tee "$OUT"

for c in $CHUNKS; do
  for s in $STREAMS; do run "$c" "$s" big.bin | tee -a "$OUT"; done
done
run 1M 4 small | tee -a "$OUT"
echo
echo "Saved to $OUT"
