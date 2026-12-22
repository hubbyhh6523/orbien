#!/usr/bin/env bash
# E2E - 19: P2P hole-punching behind NAT (#7 slices 2-3)
#
# Real network namespaces + iptables NAT between two clients:
#   cone        both clients behind separate cone NATs -> Direct
#   one-side    visitor behind NAT, service on the server net -> Direct
#   one-side-symmetric  visitor behind symmetric NAT, service
#               public -> Direct via peer-reflexive learning
#   same-lan    both behind one NAT, STUN disabled -> Direct
#               (local interface candidates only)
#   symmetric   both behind symmetric NAT (--random-fully)
#               -> punch fails, Relay fallback carries traffic
#   wrong-key   cone NATs but visitor secretKey differs
#               -> Noise handshake fails, no Direct, echo refused
#
# Direct scenarios set allowRelay=false and no relayAddr, so a
# working echo can only have come over the direct channel; the
# visitor log must also report state=Direct.
#
# Needs root (or passwordless sudo) + iproute2 + iptables.
# Locally without them it skips with a clear message; in CI
# (CI=true) missing prerequisites are a failure, never a skip.
set -Eeuo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$script_dir/common.sh"

SUDO=""
if [[ $EUID -ne 0 ]]; then
  if sudo -n true 2>/dev/null; then
    SUDO="sudo -n"
  fi
fi
missing=""
[[ $EUID -eq 0 || -n "$SUDO" ]] || missing="$missing root/sudo"
command -v ip >/dev/null || missing="$missing iproute2"
command -v iptables >/dev/null || missing="$missing iptables"
# Probe actual netns capability (containers may forbid it even
# as root).
if [[ -z "$missing" ]]; then
  if $SUDO ip netns add orb-p2p-probe 2>/dev/null; then
    $SUDO ip netns del orb-p2p-probe 2>/dev/null || true
  else
    missing="$missing netns-permission"
  fi
fi
if [[ -n "$missing" ]]; then
  if [[ "${CI:-}" == "true" ]]; then
    echo "19-p2p-nat: FAIL prerequisites missing in CI:$missing" >&2
    exit 1
  fi
  echo "19-p2p-nat: SKIP (prerequisites missing:$missing; run as root with iproute2+iptables)"
  exit 0
fi

NS_SRV=orb-p2p-srv
NS_RA=orb-p2p-ra
NS_RB=orb-p2p-rb
NS_CA=orb-p2p-ca
NS_CB=orb-p2p-cb
ALL_NS=("$NS_SRV" "$NS_RA" "$NS_RB" "$NS_CA" "$NS_CB")
SERVER_PORT=49940
ECHO_PORT=18080
REMOTE_PORT=19000
VISITOR_PORT=12222

cleanup_ns() {
  set +e
  for ns in "${ALL_NS[@]}"; do
    $SUDO ip netns del "$ns" 2>/dev/null
  done
}
trap 'cleanup; cleanup_ns' EXIT
cleanup_ns

ns() { $SUDO ip netns exec "$1" "${@:2}"; }
# Run a binary in a namespace in the background, tracked for cleanup.
start_ns() {
  local ns_name="$1" logfile="$2"; shift 2
  $SUDO ip netns exec "$ns_name" "$@" >>"$logfile" 2>&1 &
  pids+=($!)
}

link() { # nsA ifA addrA nsB ifB addrB
  $SUDO ip link add "$2" type veth peer name "$5"
  $SUDO ip link set "$2" netns "$1"
  $SUDO ip link set "$5" netns "$4"
  ns "$1" ip addr add "$3" dev "$2"
  ns "$4" ip addr add "$6" dev "$5"
  ns "$1" ip link set "$2" up
  ns "$4" ip link set "$5" up
}

nat_router() { # ns wan_if lan_net symmetric(0/1)
  ns "$1" sysctl -qw net.ipv4.ip_forward=1
  local extra=""
  [[ "$4" == "1" ]] && extra="--random-fully"
  # shellcheck disable=SC2086
  ns "$1" iptables -t nat -A POSTROUTING -s "$3" -o "$2" -j MASQUERADE $extra
  ns "$1" iptables -A FORWARD -j ACCEPT
}

# setup_topology <mode>
# Sets: A_SERVER (server addr for visitor), B_SERVER, A_STUN, B_STUN
setup_topology() {
  local mode="$1"
  cleanup_ns
  for ns_name in "${ALL_NS[@]}"; do $SUDO ip netns add "$ns_name"; done
  for ns_name in "${ALL_NS[@]}"; do ns "$ns_name" ip link set lo up; done

  # Server <-> router A (45.0.1.0/24), router A <-> client A (LAN)
  link "$NS_SRV" srv-ra 45.0.1.1/24 "$NS_RA" ra-wan 45.0.1.2/24
  link "$NS_RA" ra-lan 192.168.1.1/24 "$NS_CA" ca0 192.168.1.2/24
  ns "$NS_CA" ip route add default via 192.168.1.1
  A_SERVER=45.0.1.1
  A_STUN=45.0.1.1

  case "$mode" in
    cone|symmetric|wrong-key)
      link "$NS_SRV" srv-rb 45.0.2.1/24 "$NS_RB" rb-wan 45.0.2.2/24
      link "$NS_RB" rb-lan 192.168.2.1/24 "$NS_CB" cb0 192.168.2.2/24
      ns "$NS_CB" ip route add default via 192.168.2.1
      B_SERVER=45.0.2.1
      B_STUN=45.0.2.1
      local sym=0; [[ "$mode" == "symmetric" ]] && sym=1
      nat_router "$NS_RA" ra-wan 192.168.1.0/24 "$sym"
      nat_router "$NS_RB" rb-wan 192.168.2.0/24 "$sym"
      ;;
    one-side|one-side-symmetric)
      # Service client directly on the server network, no NAT.
      link "$NS_SRV" srv-cb 45.0.2.1/24 "$NS_CB" cb0 45.0.2.3/24
      ns "$NS_CB" ip route add default via 45.0.2.1
      ns "$NS_SRV" sysctl -qw net.ipv4.ip_forward=1
      B_SERVER=45.0.2.1
      B_STUN=45.0.2.1
      # Symmetric visitor: its probes reach the responder from
      # an unadvertised port; only peer-reflexive learning on
      # the responder can complete this punch.
      local sym=0; [[ "$mode" == "one-side-symmetric" ]] && sym=1
      nat_router "$NS_RA" ra-wan 192.168.1.0/24 "$sym"
      ;;
    same-lan)
      # Both clients behind router A on one LAN.
      link "$NS_RA" ra-lan2 192.168.1.254/24 "$NS_CB" cb0 192.168.1.3/24
      ns "$NS_CB" ip route add default via 192.168.1.254
      B_SERVER=45.0.1.1
      B_STUN=45.0.1.1
      nat_router "$NS_RA" ra-wan 192.168.1.0/24 0
      ;;
    *) echo "unknown mode $mode" >&2; return 1 ;;
  esac
}

# Test pairing secrets (base64 of 32 bytes; not real secrets).
P2P_KEY="AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
P2P_WRONG_KEY="Hx4dHBsaGRgXFhUUExIREA8ODQwLCgkIBwYFBAMCAQA="

run_scenario() {
  local mode="$1" expect_state="$2" allow_relay="$3" stun_list="$4"
  local visitor_key="${5:-$P2P_KEY}" expect_echo="${6:-ok}"
  echo "=== scenario: $mode (expect $expect_state) ==="
  setup_topology "$mode"

  local dir="$RUN_DIR/p2p-nat-$mode"
  mkdir -p "$dir"
  cat >"$dir/server.toml" <<EOF
listen = "0.0.0.0:$SERVER_PORT"
[auth]
type = "token"
token = "$E2E_TOKEN"
[transport]
tcpMux = false
EOF
  cat >"$dir/responder.toml" <<EOF
server = "$B_SERVER:$SERVER_PORT"
user = "p2p-responder"
[auth]
type = "token"
token = "$E2E_TOKEN"
[transport]
tcpMux = false
[transport.tls]
insecureSkipVerify = true
[p2p]
stunServers = $stun_list
timeoutSecs = 5
[[tunnels]]
name = "svc"
protocol = "tcp"
service = "127.0.0.1:$ECHO_PORT"
remotePort = $REMOTE_PORT
p2p = { service = true, secretKey = "$P2P_KEY" }
EOF
  rm -f "$dir/responder.toml.session_id"

  start_ns "$NS_SRV" "$LOG_DIR/p2p-nat-$mode-server.log" \
    "$BIN_DIR/orbien-server" -c "$dir/server.toml"
  start_ns "$NS_SRV" "$LOG_DIR/p2p-nat-$mode-stun.log" \
    python3 "$script_dir/stun_stub.py" 0.0.0.0 3478
  start_ns "$NS_CB" "$LOG_DIR/p2p-nat-$mode-echo.log" \
    python3 "$script_dir/tcp_echo.py" 127.0.0.1 $ECHO_PORT
  start_ns "$NS_CB" "$LOG_DIR/p2p-nat-$mode-responder.log" \
    "$BIN_DIR/orbien" -c "$dir/responder.toml"

  # Wait for the responder session id sidecar.
  local sid="" tries=0
  while (( tries < 80 )); do
    if [[ -s "$dir/responder.toml.session_id" ]]; then
      sid="$(cat "$dir/responder.toml.session_id")"
      [[ -n "$sid" ]] && break
    fi
    sleep 0.25; tries=$((tries + 1))
  done
  [[ -n "$sid" ]] || { echo "responder never logged in" >&2; tail -n 40 "$LOG_DIR/p2p-nat-$mode-responder.log" >&2; return 1; }
  echo "responder session: $sid"

  local relay_line=""
  if [[ "$allow_relay" == "true" ]]; then
    relay_line="relayAddr = \"$A_SERVER:$REMOTE_PORT\""
  fi
  cat >"$dir/visitor.toml" <<EOF
server = "$A_SERVER:$SERVER_PORT"
user = "p2p-visitor"
[auth]
type = "token"
token = "$E2E_TOKEN"
[transport]
tcpMux = false
[transport.tls]
insecureSkipVerify = true
[p2p]
stunServers = $stun_list
timeoutSecs = 5
allowRelay = $allow_relay
[[p2p.visitors]]
name = "svc-remote"
bindAddr = "127.0.0.1"
bindPort = $VISITOR_PORT
peerSessionId = "$sid"
tunnelName = "svc"
secretKey = "$visitor_key"
$relay_line
EOF
  start_ns "$NS_CA" "$LOG_DIR/p2p-nat-$mode-visitor.log" \
    "$BIN_DIR/orbien" -c "$dir/visitor.toml"

  # Echo through the visitor listener; negotiation + retries get
  # a generous window (budget 8s, backoff between attempts).
  local ok=0
  local tries_max=40
  [[ "$expect_echo" == "fail" ]] && tries_max=25
  for _ in $(seq 1 $tries_max); do
    if ns "$NS_CA" python3 "$script_dir/tcp_check.py" 127.0.0.1 $VISITOR_PORT \
        >"$LOG_DIR/p2p-nat-$mode-check.log" 2>&1; then
      ok=1; break
    fi
    sleep 1
  done
  if [[ "$expect_echo" == "fail" ]]; then
    if [[ $ok -eq 1 ]]; then
      echo "echo through visitor unexpectedly succeeded ($mode)" >&2
      return 1
    fi
    # Handshake must have been attempted and refused, and the
    # visitor must never have reported Direct.
    grep -q "handshake failed" "$LOG_DIR/p2p-nat-$mode-responder.log" \
      "$LOG_DIR/p2p-nat-$mode-visitor.log" || {
      echo "no handshake failure logged ($mode)" >&2
      tail -n 40 "$LOG_DIR/p2p-nat-$mode-visitor.log" >&2
      tail -n 40 "$LOG_DIR/p2p-nat-$mode-responder.log" >&2
      return 1
    }
    if grep -q "state=Direct" "$LOG_DIR/p2p-nat-$mode-visitor.log"; then
      echo "visitor reported Direct despite wrong key ($mode)" >&2
      return 1
    fi
    echo "PASS: $mode echo refused, handshake failed, never Direct"
    cleanup
    pids=()
    cleanup_ns
    sleep 0.5
    return 0
  fi
  if [[ $ok -ne 1 ]]; then
    echo "echo through visitor failed ($mode)" >&2
    tail -n 40 "$LOG_DIR/p2p-nat-$mode-visitor.log" >&2
    tail -n 40 "$LOG_DIR/p2p-nat-$mode-responder.log" >&2
    return 1
  fi
  wait_log "$LOG_DIR/p2p-nat-$mode-visitor.log" "state=$expect_state" 90
  echo "PASS: $mode echo ok, visitor state=$expect_state"

  # Stop this scenario's processes before the next topology.
  cleanup
  pids=()
  cleanup_ns
  sleep 0.5
}

STUN_A='["45.0.1.1:3478"]'
# Per-side STUN server address differs by topology; the visitor
# and responder configs share one list in this script, so list
# both server addresses — each side resolves the reachable one
# first or falls through to the next.
STUN_BOTH='["45.0.1.1:3478", "45.0.2.1:3478"]'
run_scenario cone Direct false "$STUN_BOTH"
run_scenario one-side Direct false "$STUN_BOTH"
run_scenario one-side-symmetric Direct false "$STUN_BOTH"
run_scenario same-lan Direct false '[]'
run_scenario symmetric Relay true "$STUN_BOTH"
run_scenario wrong-key Failed false "$STUN_BOTH" "$P2P_WRONG_KEY" fail

echo "19-p2p-nat: all scenarios passed"
