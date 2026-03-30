#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PCAP_DIR="$SCRIPT_DIR/pcap"
LOG_DIR="$SCRIPT_DIR/logs"
ATTACKER_SCRIPT="$SCRIPT_DIR/attacker_client.py"

mkdir -p "$PCAP_DIR" "$LOG_DIR"

SERVERS=(
    "kea:attacker-client-kea:kea-dhcp-server"
    "dnsmasq:attacker-client-dnsmasq:dnsmasq-dhcp-server"
    "iscdhcpd:attacker-client-iscdhcpd:iscdhcpd-dhcp-server"
)

echo "============================================"
echo " PoC: DHCP Option 60 Vendor Class Bypass"
echo "============================================"
echo ""

# ── Pre-flight checks ────────────────────────────────────
echo "[*] Checking containers..."
for entry in "${SERVERS[@]}"; do
    IFS=: read -r name attacker server <<< "$entry"
    for c in "$attacker" "$server"; do
        status=$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null || echo "missing")
        if [ "$status" != "true" ]; then
            echo "[ERROR] $c not running (status=$status)"
            echo "  Run:  docker compose up -d"
            exit 1
        fi
    done
done
echo "[OK] All containers running"

# ── Clean up any previous tcpdump ─────────────────────────
for entry in "${SERVERS[@]}"; do
    IFS=: read -r name attacker server <<< "$entry"
    docker exec "$attacker" pkill -f tcpdump 2>/dev/null || true
done
sleep 1

OVERALL=0

for entry in "${SERVERS[@]}"; do
    IFS=: read -r name attacker server <<< "$entry"

    echo ""
    echo "######################################################"
    echo "# Target: $name  (server=$server  attacker=$attacker)"
    echo "######################################################"

    # Start packet capture
    docker exec -d "$attacker" \
        tcpdump -i eth0 -w "/tmp/option60_${name}.pcap" \
        "port 67 or port 68" 2>/dev/null || true
    sleep 1

    # Copy script into container and run
    docker cp "$ATTACKER_SCRIPT" "$attacker:/tmp/attacker_client.py"

    set +e
    docker exec "$attacker" python3 /tmp/attacker_client.py \
        --server-name "$name" 2>&1 | tee "$LOG_DIR/${name}.log"
    rc=${PIPESTATUS[0]}
    set -e

    [ "$rc" -ne 0 ] && OVERALL=1

    # Stop tcpdump, collect pcap
    sleep 1
    docker exec "$attacker" pkill -f tcpdump 2>/dev/null || true
    sleep 1
    docker cp "$attacker:/tmp/option60_${name}.pcap" \
        "$PCAP_DIR/${name}.pcap" 2>/dev/null \
        || echo "[WARN] Could not retrieve pcap for $name"
done

# ── Overall summary ──────────────────────────────────────
echo ""
echo "============================================"
echo " OVERALL RESULTS"
echo "============================================"

pass=0
fail=0
for entry in "${SERVERS[@]}"; do
    IFS=: read -r name attacker server <<< "$entry"
    if grep -q "\[SUCCESS\].*bypass CONFIRMED" "$LOG_DIR/${name}.log" 2>/dev/null; then
        echo "  $name: BYPASS CONFIRMED"
        pass=$((pass + 1))
    else
        echo "  $name: NOT CONFIRMED"
        fail=$((fail + 1))
    fi
done

echo ""
echo "Passed: $pass / $((pass + fail))"
echo "Logs:   $LOG_DIR/"
echo "Pcaps:  $PCAP_DIR/"

exit $OVERALL
