#!/usr/bin/env bash
set -euo pipefail

TRANSIT_IP="${TRANSIT_IP:-178.236.242.31}"
ENTER_IPV6="${ENTER_IPV6:-2a12:5940:ebac::2}"
EXIT_IP="${EXIT_IP:-94.241.173.190}"
EXIT_IPV6="${EXIT_IPV6:-2a03:6f02::423b}"
IFACE="${IFACE:-tun6}"

# This file is standalone; copy only this script to the corresponding server.
ROLE="exit"
LOCAL_IPV6="$EXIT_IPV6"
REMOTE_IPV6="$ENTER_IPV6"
REMOTE_IPV4="$TRANSIT_IP"

usage() {
    echo "Usage: sudo [TRANSIT_IP=... ENTER_IPV6=... EXIT_IP=... EXIT_IPV6=... IFACE=...] bash setup-tunnel-$ROLE-v6.sh up|down"
    echo "Run on the $ROLE server. Both directions use the tunnel. See docs/tunnels.md."
}

die() { echo "ERROR: $*" >&2; exit 1; }

# Verify before reusing or deleting an interface, including manually created tun6.
check_tunnel() {
    ip -j -6 tunnel show "$IFACE" | python3 -I -c '
import ipaddress, json, sys
try:
    rows = json.load(sys.stdin)
    assert len(rows) == 1
    row = rows[0]
    assert row["ifname"] == sys.argv[1] and row["mode"] == "ip/ipv6"
    assert ipaddress.IPv6Address(row["local"]) == ipaddress.IPv6Address(sys.argv[2])
    assert ipaddress.IPv6Address(row["remote"]) == ipaddress.IPv6Address(sys.argv[3])
except (ValueError, KeyError, AssertionError, TypeError):
    sys.exit("ERROR: Existing interface is not the expected ipip6 tunnel; refusing to change it.")
' "$IFACE" "$LOCAL_IPV6" "$REMOTE_IPV6"
}

# Do not replace an existing host route belonging to another interface/gateway.
check_route() {
    ROUTE_EXISTS="$(ip -j -4 route show table main exact "$REMOTE_IPV4/32" | python3 -I -c '
import json, sys
try:
    rows = json.load(sys.stdin)
    if rows:
        assert len(rows) == 1
        row = rows[0]
        assert row.get("dev") == sys.argv[1] and "gateway" not in row
        assert row.get("type", "unicast") == "unicast" and "multipath" not in row
    print("yes" if rows else "no")
except (ValueError, KeyError, AssertionError, TypeError):
    sys.exit("ERROR: Conflicting IPv4 host route; inspect it before continuing.")
' "$IFACE")"
}

firewall_rule() {
    local action="$1" chain="$2" source="$3" destination="$4" status
    local -a args=(-p 4 -s "$source/128" -d "$destination/128" -j ACCEPT)
    if ip6tables -w 10 -C "$chain" "${args[@]}"; then
        status=0
    else
        status=$?
        [[ $status == 1 ]] || return "$status"
    fi
    if [[ "$action" == up ]]; then
        if [[ $status == 1 ]]; then
            ip6tables -w 10 -I "$chain" 1 "${args[@]}"
        fi
    else
        while [[ $status == 0 ]]; do
            ip6tables -w 10 -D "$chain" "${args[@]}"
            if ip6tables -w 10 -C "$chain" "${args[@]}"; then
                status=0
            else
                status=$?
                [[ $status == 1 ]] || return "$status"
            fi
        done
    fi
}

up_tunnel() {
    check_route
    if [[ "$TUNNEL_EXISTS" == yes ]]; then
        check_tunnel
    else
        ip -6 tunnel add "$IFACE" mode ipip6 local "$LOCAL_IPV6" remote "$REMOTE_IPV6"
    fi
    firewall_rule up INPUT "$REMOTE_IPV6" "$LOCAL_IPV6"
    firewall_rule up OUTPUT "$LOCAL_IPV6" "$REMOTE_IPV6"
    ip link set dev "$IFACE" up
    if [[ "$ROUTE_EXISTS" == no ]]; then
        ip -4 route add "$REMOTE_IPV4/32" dev "$IFACE"
    fi
}

down_tunnel() {
    if [[ "$TUNNEL_EXISTS" == yes ]]; then
        check_tunnel
        # The kernel removes routes via this interface when it deletes the link.
        ip -6 tunnel del "$IFACE"
    fi
    firewall_rule down INPUT "$REMOTE_IPV6" "$LOCAL_IPV6"
    firewall_rule down OUTPUT "$LOCAL_IPV6" "$REMOTE_IPV6"
}

[[ $# == 1 ]] || { usage >&2; exit 2; }
ACTION="$1"
case "$ACTION" in
    -h|--help) usage; exit 0 ;;
    up|down) ;;
    *) usage >&2; exit 2 ;;
esac
[[ $EUID -eq 0 ]] || die "Run as root."
for command in ip ip6tables python3 flock; do
    command -v "$command" >/dev/null || die "Required command not found: $command"
done
# Canonicalize IPv6 so equivalent compressed and expanded addresses match.
ADDRESSES="$(python3 -I - "$TRANSIT_IP" "$EXIT_IP" "$LOCAL_IPV6" "$REMOTE_IPV6" <<'VALIDATE'
import ipaddress, sys
try:
    entry, exit = (ipaddress.IPv4Address(v) for v in sys.argv[1:3])
    local, remote = (ipaddress.IPv6Address(v) for v in sys.argv[3:5])
    assert entry != exit and local != remote, 'Entry and exit addresses must differ'
    assert not any(a.is_unspecified or a.is_multicast or a.is_link_local or a.is_loopback or a.scope_id for a in (local, remote)), 'Use routable, unscoped IPv6 addresses'
    print(local, remote)
except (ValueError, AssertionError) as exc:
    sys.exit(f'ERROR: {exc}')
VALIDATE
)"
read -r LOCAL_IPV6 REMOTE_IPV6 <<< "$ADDRESSES"
[[ "$IFACE" =~ ^[a-zA-Z0-9_-]{1,15}$ ]] || die "Invalid interface name: $IFACE"
exec 9>/run/lock/amnezia-network.lock
flock -x -w 30 9 || die "Another network operation is running."
TUNNEL_EXISTS="$(ip -j link show | python3 -I -c '
import json, sys
print("yes" if any(row["ifname"] == sys.argv[1] for row in json.load(sys.stdin)) else "no")
' "$IFACE")"

case "$ACTION" in
    up) up_tunnel ;;
    down) down_tunnel ;;
esac
if command -v netfilter-persistent >/dev/null 2>&1; then
    netfilter-persistent save
else
    echo "WARNING: firewall changes are runtime-only; netfilter-persistent is not installed."
fi
echo "Tunnel $ACTION complete on $ROLE: $IFACE ($LOCAL_IPV6 -> $REMOTE_IPV6)."
echo "Tunnel and host route are runtime-only; run up again after reboot."
