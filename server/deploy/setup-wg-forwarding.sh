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
# Ask the kernel to resolve an off-link destination. This sends no packets.
wan=$(ip -4 route get 192.0.2.1 | awk '
    NR == 1 { for (i = 2; i < NF; i++) if ($i == "dev") print $(i + 1) }')
if [[ ! $wan =~ ^[[:alnum:]_.-]+$ || $wan == wg0 || $wan == lo ]]; then
    echo 'No usable external interface in the IPv4 route lookup.' >&2
    exit 1
fi

# Assigning the /24 creates a connected route, which could divert existing
# management traffic. Check both containing networks and more-specific routes.
subnet=10.0.0.0/24
address=10.0.0.1/24
parents=$(ip -4 -o route show table all match "$subnet")
children=$(ip -4 -o route show table all root "$subnet")
if ! awk '
    !NF || $1 == "default" || $2 == "default" { next }
    {
        wg = 0
        for (i = 1; i < NF; i++) if ($i == "dev") {
            if ($(i + 1) != "wg0") exit 1
            wg = 1
        }
        if (!wg) exit 1
    }' <<< "$parents
$children"; then
    echo "An existing route outside wg0 overlaps $subnet. Check management access." >&2
    exit 1
fi
current=$(ip -4 -o address show dev wg0 | awk '$3 == "inet" && $4 ~ /^10\.0\.0\./ {print $4}')
if [[ -n $current && $current != "$address" ]]; then
    echo "Conflicting address on wg0. Expected $address." >&2
    exit 1
fi
if [[ -z $current && ${SSH_CONNECTION:-} == 10.0.0.* ]]; then
    echo "SSH client address overlaps $subnet. Refusing to change routes." >&2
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
    local table=$1 chain=$2 status error
    shift 2
    local -a rule=("$@" -m comment --comment routex-wg0)
    local -a check=(iptables -w -t "$table" -C "$chain" "${rule[@]}")
    local -a insert=(iptables -w -t "$table" -I "$chain" 1 "${rule[@]}")
    if "$dry_run"; then
        printf '%q ' "${check[@]}"
        printf '|| { [ "$?" -eq 1 ] && '
        printf '%q ' "${insert[@]}"
        printf '; }\n'
    elif error=$("${check[@]}" 2>&1); then
        return 0
    else
        status=$?
        if (( status != 1 )); then
            printf 'iptables check failed (%s/%s): %s\n' "$table" "$chain" "$error" >&2
            return "$status"
        fi
        "${insert[@]}"
    fi
}

if [[ -z $current ]]; then
    run ip -4 address add "$address" dev wg0
fi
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
