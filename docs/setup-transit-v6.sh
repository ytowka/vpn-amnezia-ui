#!/usr/bin/env bash
set -euo pipefail

TRANSIT_IP="${TRANSIT_IP:-178.236.242.31}"
EXIT_IP="${EXIT_IP:-94.241.173.190}"
PORT="${PORT:-4955}"
# PORT remains the legacy shorthand for the same port on both servers.
ENTRY_PORTS="${ENTRY_PORTS-$PORT}"
EXIT_PORT="${EXIT_PORT-$PORT}"
IFACE="${IFACE:-tun6}"

usage() {
    cat <<'HELP'
Usage: sudo [TRANSIT_IP=... EXIT_IP=... ENTRY_PORTS=20000:40000 EXIT_PORT=4955 IFACE=...] bash setup-transit-v6.sh add|delete
  add     Add UDP DNAT, SNAT and FORWARD rules (default for compatibility).
  delete  Delete matching rules, including rules from the original script.
ENTRY_PORTS accepts a single port or inclusive MIN:MAX (also MIN-MAX).
PORT=4955 is the default for both ENTRY_PORTS and EXIT_PORT.
Run on the entry server, after creating its tunnel. See docs/tunnels.md.
HELP
}

die() { echo "ERROR: $*" >&2; exit 1; }

# Exit 1 means missing; errors such as a lock timeout must stop the script.
rule() {
    local action="$1" table="$2" chain="$3" status
    shift 3
    if iptables -w 10 -t "$table" -C "$chain" "$@"; then
        status=0
    else
        status=$?
        [[ $status == 1 ]] || return "$status"
    fi
    if [[ "$action" == add ]]; then
        if [[ $status == 1 ]]; then
            iptables -w 10 -t "$table" -I "$chain" 1 "$@"
        fi
    else
        while [[ $status == 0 ]]; do
            iptables -w 10 -t "$table" -D "$chain" "$@"
            if iptables -w 10 -t "$table" -C "$chain" "$@"; then
                status=0
            else
                status=$?
                [[ $status == 1 ]] || return "$status"
            fi
        done
    fi
}

transit_rules() {
    local action="$1"
    if [[ "$ENTRY_PORTS" != "$EXIT_PORT" ]]; then
        mapped_rules "$action"
        return
    fi
    # Keep the original rule shape so legacy rules can still be deleted.
    local PORT="$EXIT_PORT"
    rule "$action" nat PREROUTING -d "$TRANSIT_IP" -p udp --dport "$PORT" \
        -j DNAT --to-destination "$EXIT_IP:$PORT"
    rule "$action" nat POSTROUTING -o "$IFACE" -d "$EXIT_IP" -p udp --dport "$PORT" \
        -j SNAT --to-source "$TRANSIT_IP"
    rule "$action" filter FORWARD -o "$IFACE" -d "$EXIT_IP" -p udp --dport "$PORT" -j ACCEPT
    rule "$action" filter FORWARD -i "$IFACE" -s "$EXIT_IP" -p udp --sport "$PORT" \
        -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
}

mapped_rules() {
    local action="$1"
    # Distinguish mappings that share an exit port: deleting one must not
    # remove another mapping's SNAT/FORWARD rules, or legacy single-port rules.
    local -a tag=(-m comment --comment "amnezia-transit:$ENTRY_PORTS:$EXIT_PORT")
    local -a original=(-m conntrack --ctorigdst "$TRANSIT_IP" --ctorigdstport "$ENTRY_PORTS")
    rule "$action" nat PREROUTING -d "$TRANSIT_IP" -p udp --dport "$ENTRY_PORTS" \
        "${tag[@]}" -j DNAT --to-destination "$EXIT_IP:$EXIT_PORT"
    rule "$action" nat POSTROUTING -o "$IFACE" -d "$EXIT_IP" -p udp --dport "$EXIT_PORT" \
        "${original[@]}" --ctdir ORIGINAL "${tag[@]}" -j SNAT --to-source "$TRANSIT_IP"
    rule "$action" filter FORWARD -o "$IFACE" -d "$EXIT_IP" -p udp --dport "$EXIT_PORT" \
        "${original[@]}" --ctdir ORIGINAL "${tag[@]}" -j ACCEPT
    rule "$action" filter FORWARD -i "$IFACE" -s "$EXIT_IP" -p udp --sport "$EXIT_PORT" \
        "${original[@]}" --ctdir REPLY --ctstate ESTABLISHED,RELATED "${tag[@]}" -j ACCEPT
}

add_rules() {
    ip link show dev "$IFACE" >/dev/null
    # Shared host setting: deletion deliberately does not disable forwarding.
    printf 'net.ipv4.ip_forward=1\n' > /etc/sysctl.d/99-amnezia-transit.conf
    sysctl -p /etc/sysctl.d/99-amnezia-transit.conf
    transit_rules add
}

delete_rules() {
    transit_rules delete
}

[[ $# -le 1 ]] || { usage >&2; exit 2; }
ACTION="${1:-add}"
case "$ACTION" in
    -h|--help) usage; exit 0 ;;
    add|delete) ;;
    *) usage >&2; exit 2 ;;
esac
[[ $EUID -eq 0 ]] || die "Run as root."
for command in ip iptables sysctl python3 flock; do
    command -v "$command" >/dev/null || die "Required command not found: $command"
done
PORTS="$(python3 -I - "$TRANSIT_IP" "$EXIT_IP" "$ENTRY_PORTS" "$EXIT_PORT" <<'PY'
import ipaddress, re, sys
try:
    entry, exit = (ipaddress.IPv4Address(v) for v in sys.argv[1:3])
    if entry == exit:
        raise ValueError('Entry and exit IPv4 must differ')
    match = re.fullmatch(r'([0-9]{1,5})(?:[:-]([0-9]{1,5}))?', sys.argv[3])
    if not match or not re.fullmatch(r'[0-9]{1,5}', sys.argv[4]):
        raise ValueError('Expected ENTRY_PORTS=PORT or MIN:MAX, EXIT_PORT=PORT')
    first, last = int(match[1]), int(match[2] or match[1])
    exit_port = int(sys.argv[4])
    if not 1 <= first <= last <= 65535 or not 1 <= exit_port <= 65535:
        raise ValueError('UDP ports must be 1..65535 and MIN <= MAX')
    print(str(first) if first == last else f'{first}:{last}', exit_port)
except ValueError as exc:
    sys.exit(f'ERROR: {exc}')
PY
)"
read -r ENTRY_PORTS EXIT_PORT <<< "$PORTS"
[[ "$IFACE" =~ ^[a-zA-Z0-9_-]{1,15}$ ]] || die "Invalid interface name: $IFACE"
exec 9>/run/lock/amnezia-network.lock
flock -x -w 30 9 || die "Another network operation is running."

case "$ACTION" in
    add) add_rules ;;
    delete) delete_rules ;;
esac

if command -v netfilter-persistent >/dev/null 2>&1; then
    netfilter-persistent save
else
    echo "WARNING: firewall changes are runtime-only; netfilter-persistent is not installed."
fi
echo "Transit $ACTION complete: $TRANSIT_IP:$ENTRY_PORTS -> $EXIT_IP:$EXIT_PORT via $IFACE"
