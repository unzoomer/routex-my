#!/usr/bin/env bash
# Run after wg-quick has configured wg0. Do not read or rewrite its private key.
set -euo pipefail

dry_run=false
case "${1:-}" in
    --dry-run) dry_run=true; shift ;;
    -h|--help) echo "Usage: $0 [--dry-run]"; exit 0 ;;
esac
if (( $# )); then
    echo "Usage: $0 [--dry-run]" >&2
    exit 2
fi
if ! "$dry_run" && (( EUID != 0 )); then
    echo 'Run as root.' >&2
    exit 1
fi

# Read the active server configuration, including any override of ListenPort.
port=$(wg show wg0 listen-port)
if [[ ! $port =~ ^[1-9][0-9]{0,4}$ ]] || (( port > 65535 )); then
    echo 'wg0 has no valid UDP listen port.' >&2
    exit 1
fi
wan=$(ip -4 route show default | awk '
    $1 == "default" {
        for (i = 2; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }
    }')
if [[ -z $wan || $wan == wg0 || $wan == lo ]]; then
    echo 'No usable external interface in the default IPv4 route.' >&2
    exit 1
fi

run() {
    if "$dry_run"; then
        printf '%q ' "$@"
        printf '\n'
    else
        "$@"
    fi
}

# Prepend the exception so a terminal DROP/REJECT cannot shadow it.
ensure_rule() {
    local table=$1 chain=$2
    shift 2
    local -a rule=("$@" -m comment --comment routex-wg0)
    local -a check=(iptables -w -t "$table" -C "$chain" "${rule[@]}")
    if "$dry_run"; then
        printf '%q ' "${check[@]}"
        printf '|| '
    elif "${check[@]}" 2>/dev/null; then
        return 0
    fi
    run iptables -w -t "$table" -I "$chain" 1 "${rule[@]}"
}

# server/internal/api/api.go reserves .1 and assigns .2 through .254 to peers.
subnet=10.0.0.0/24
run ip -4 address replace 10.0.0.1/24 dev wg0
ensure_rule filter INPUT -i "$wan" -p udp --dport "$port" -j ACCEPT
ensure_rule filter FORWARD -i wg0 -o "$wan" -s "$subnet" -j ACCEPT
ensure_rule filter FORWARD -i "$wan" -o wg0 -d "$subnet" \
    -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
ensure_rule nat POSTROUTING -s "$subnet" -o "$wan" -j MASQUERADE

sysctl_file=/etc/sysctl.d/90-routex-wg-forwarding.conf
if "$dry_run"; then
    printf 'echo net.ipv4.ip_forward=1 > %q\n' "$sysctl_file"
else
    echo net.ipv4.ip_forward=1 > "$sysctl_file"
fi
run sysctl -p "$sysctl_file"
