#!/usr/bin/env bash
# Builds a private two-machine network inside this computer, runs good and bad
# services on it, and records the traffic to samples/. Nothing leaves the machine.
#
# Usage: lab/make_captures.sh [name...]     (default: all of them)
#
# Needs root, for network namespaces. Packages on Debian or Ubuntu:
#   iproute2 ethtool tcpdump openssl python3 wireshark-common
set -euo pipefail
cd "$(dirname "$0")"

work=work out=../samples
server=10.77.0.1 client=10.77.0.2
rm -rf "$work"
mkdir -p "$work" "$out"

pids=()
cleanup() {
    # Stops only what this script started.
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    for ns in nca-server nca-client; do ip netns del "$ns" 2>/dev/null || true; done
}
trap cleanup EXIT
trap 'echo "failed at line $LINENO, see lab/work/log" >&2' ERR
cleanup

# Background programs are started with "ip netns exec" directly, not through these
# functions, so that $! is the program itself and can be used to stop it.
on_server() { ip netns exec nca-server "$@"; }
on_client() { ip netns exec nca-client "$@"; }

# Two namespaces joined by a virtual cable.
ip netns add nca-server
ip netns add nca-client
ip link add nca0 netns nca-server type veth peer name nca0 netns nca-client
on_server ip addr add "$server/24" dev nca0
on_client ip addr add "$client/24" dev nca0
for side in on_server on_client; do
    $side sysctl -qw net.ipv6.conf.all.disable_ipv6=1 2>/dev/null || true
    $side ip link set nca0 up
    # Without this the kernel leaves checksums and packet splitting to the
    # "network card", and the capture would not look like a real wire.
    $side ethtool -K nca0 tx off tso off gso off gro off >/dev/null
done

# One reasonable certificate and one that is wrong in every way we check for.
openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes -subj "/CN=mail.lab.test" \
    -addext "subjectAltName=DNS:mail.lab.test,DNS:shop.lab.test" \
    -keyout "$work/good.key" -out "$work/good.pem" 2>>"$work/log"
openssl req -newkey rsa:1024 -sha1 -nodes -subj "/CN=old.lab.test" \
    -keyout "$work/bad.key" -out "$work/bad.csr" 2>>"$work/log"
mkdir -p "$work/ca" && : > "$work/ca/index"
printf '%s\n' '[ca]' 'default_ca=lab' '[lab]' "database=$work/ca/index" \
    "new_certs_dir=$work/ca" 'rand_serial=yes' 'policy=any' '[any]' 'commonName=supplied' > "$work/ca.cnf"
openssl ca -batch -selfsign -md sha1 -in "$work/bad.csr" -keyfile "$work/bad.key" \
    -startdate 20150101000000Z -enddate 20160101000000Z -notext -out "$work/bad.pem" \
    -config "$work/ca.cnf" 2>>"$work/log"

record() { # record <name> <command...>
    local name=$1; shift
    ip netns exec nca-client tcpdump -q -i nca0 -w "$work/$name.pcap" --immediate-mode ip 2>/dev/null &
    local pid=$!
    sleep 1
    "$@"
    sleep 1
    kill -INT "$pid"; wait "$pid" || true
    cp "$work/$name.pcap" "$out/$name.pcap"
}

tls_server() { # tls_server <port> <cert> [options...]
    local port=$1 cert=$2; shift 2
    ip netns exec nca-server openssl s_server -quiet -www -accept "$server:$port" \
        -cert "$work/$cert.pem" -key "$work/$cert.key" "$@" >/dev/null 2>&1 &
    pids+=($!)
}

tls_get() { # tls_get <port> <host> [options...]
    local port=$1 host=$2; shift 2
    printf 'GET / HTTP/1.0\r\n\r\n' | on_client timeout 5 openssl s_client -quiet \
        -connect "$server:$port" -servername "$host" "$@" >/dev/null 2>&1 || true
}

tls_server 443 good -tls1_3
tls_server 4431 bad -tls1 -cipher 'AES128-SHA:@SECLEVEL=0'
tls_server 4432 good -tls1_2 -cipher 'NULL-SHA256:@SECLEVEL=0'
tls_server 4433 good -tls1_2 -cipher 'ECDHE-RSA-CHACHA20-POLY1305'
ip netns exec nca-server python3 services.py serve "$server" "$work/good.pem" "$work/good.key" &
pids+=($!)
sleep 1

modern() {
    tls_get 443 shop.lab.test -tls1_3
}
legacy() {
    tls_get 4431 shop.lab.test -tls1 -cipher 'AES128-SHA:@SECLEVEL=0'
    tls_get 4432 shop.lab.test -tls1_2 -cipher 'NULL-SHA256:AES128-SHA:@SECLEVEL=0'
    tls_get 4433 shop.lab.test -tls1_2
}
wanted=("$@")
[ $# -gt 0 ] || wanted=(modern legacy cleartext starttls fragments)
for name in "${wanted[@]}"; do
    case "$name" in
        modern | legacy) record "$name" "$name" ;;
        cleartext | starttls | fragments)
            record "$name" on_client python3 services.py "$name" "$server" ;;
        *) echo "unknown capture $name" >&2; exit 1 ;;
    esac
done
if [ -f "$out/starttls.pcap" ]; then # Wireshark saves pcapng, so one sample uses it
    editcap -F pcapng "$out/starttls.pcap" "$out/starttls.pcapng"
    rm "$out/starttls.pcap"
fi
ls -l "$out"
