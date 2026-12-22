#!/bin/sh
# A lab made of containers, without root and without the host network:
#
#   phone ──inet── vps ──web── site
#                   │
#                  inet
#                   │
#                  lxc ──home── service
#
# The phone and the LXC gateway connect through wg-quick with configs issued by the
# panel. The VPS uses deploy/host.nft, the gateway uses the lines suggested by the UI.
set -eu
cd "$(dirname "$0")/.."
P=wgpanel-lab
IMG=localhost/$P

cleanup() {
	podman rm -f -t 0 $P-vps $P-lxc $P-phone $P-visitor $P-site $P-service >/dev/null 2>&1 || true
	podman network rm $P-inet $P-home $P-web >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

podman build -q -t $IMG - >/dev/null <<'F'
FROM docker.io/library/alpine
RUN apk add --no-cache wireguard-tools nftables iproute2 curl busybox-extras socat
RUN mkdir -p /www/cgi-bin && printf '#!/bin/sh\necho; echo "$REMOTE_ADDR"\n' >/www/cgi-bin/ip && chmod +x /www/cgi-bin/ip \
 && head -c 5000000 /dev/zero >/www/big
F

# --internal: there is no way around between the networks, only the tunnel.
podman network create --internal --subnet 172.30.1.0/24 $P-inet >/dev/null
podman network create --internal --subnet 192.168.222.0/24 $P-home >/dev/null
podman network create --internal --ipv6 --subnet 172.30.3.0/24 --subnet fd30:3::/64 $P-web >/dev/null

# up NAME [podman arguments]
up() {
	n=$1; shift
	podman run -d --name $P-$n --security-opt label=disable --cap-add=NET_ADMIN \
		--sysctl net.ipv4.conf.all.src_valid_mark=1 "$@" >/dev/null
}
up vps --network $P-inet:ip=172.30.1.2 --network $P-web:ip=172.30.3.2 --tmpfs /data -e WG_ENDPOINT=172.30.1.2 -e LISTEN_VPN=true \
	--sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
	-v "$PWD/bin/wgpanel:/wgpanel:ro" -v "$PWD/deploy/host.nft:/host.nft:ro" $IMG /wgpanel serve
# unmask: network sysctls are writable in LXC, but Podman masks them.
up lxc --network $P-inet:ip=172.30.1.3 --network $P-home:ip=192.168.222.3 --security-opt unmask=/proc/sys $IMG sleep 600
up phone --network $P-inet:ip=172.30.1.4 --sysctl net.ipv6.conf.all.disable_ipv6=0 $IMG sleep 600
up visitor --network $P-inet:ip=172.30.1.5 $IMG sleep 600
up service --network $P-home:ip=192.168.222.10 $IMG httpd -f -p 80 -h /www
up site --network $P-web:ip=172.30.3.10,ip6=fd30:3::10 $IMG httpd -f -p 80 -h /www

on() { n=$1; shift; podman exec -i $P-$n "$@"; }
FAILED=0
check() { # check DESCRIPTION WANT GOT
	if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: want '$2', got '$3'"; FAILED=1; fi
}
# httpd listens on a dual-stack socket and prints addresses as [::ffff:1.2.3.4].
get() { on "$1" curl -s -m "${3:-4}" "$2" | sed 's/^\[\(::ffff:\)\{0,1\}//; s/\]$//' | grep . || echo "unreachable"; }
unescape() { sed "s/&#43;/+/g; s/&#34;/\"/g; s/&#39;/'/g; s/&amp;/\&/g"; }
block() { sed -n "/<pre id=\"$1\">/,/<\/pre>/p" | sed 's/.*<pre[^>]*>//; s/<\/pre>.*//' | unescape; }

on vps nft -f /host.nft
on vps nft -f /host.nft # loading it twice must work
echo lab-password | on vps /wgpanel passwd 2>/dev/null
on vps curl -s -c /data/jar -d password=lab-password http://localhost:51821/login
# curl does not send a Secure cookie over http, so it is passed as a header.
COOKIE=$(on vps awk '/wgpanel/{print $6"="$7}' /data/jar)
post() { path=$1; shift; on vps curl -s -H "Cookie: $COOKIE" "$@" "http://localhost:51821$path"; }

check "the home network is unreachable without the VPN" "unreachable" "$(get phone http://192.168.222.10/cgi-bin/ip 1)"

page=$(post /peers -d name=lxc -d subnets=192.168.222.0/24)
{ echo "$page" | block conf | sed '/^\[Peer\]/,$d'
  echo "$page" | block gateway
  echo "$page" | block conf | sed -n '/^\[Peer\]/,$p'; } | on lxc sh -c 'cat >/etc/wireguard/wg0.conf'
on lxc wg-quick up wg0 2>&1 | grep -iE 'error|denied' || true

connect() { on phone sh -c 'wg-quick down phone 2>/dev/null; cat >/etc/wireguard/phone.conf; wg-quick up phone' 2>&1 | grep -iE 'error|failed|denied' || true; }
post /peers -d name=phone | block conf | connect
check "the phone reaches the home service, source is the gateway" 192.168.222.3 "$(get phone http://192.168.222.10/cgi-bin/ip)"
check "the VPS itself reaches the home service" 192.168.222.3 "$(get vps http://192.168.222.10/cgi-bin/ip)"
check "a large file arrives complete (MTU/MSS)" 5000000 "$(on phone curl -s -m 10 http://192.168.222.10/big | wc -c)"
check "the VPN address of the gateway is reachable" 0 "$(on phone ping -c1 -W2 10.8.0.2 >/dev/null 2>&1 && echo 0 || echo 1)"
check "split tunnel: other sites do not go through the VPN" "unreachable" "$(get phone http://172.30.3.10/cgi-bin/ip 1)"

post /peers -d name=full -d route=all -d ipv6=on | block conf | connect
check "all traffic: the site sees the address of the VPS (IPv4)" 172.30.3.2 "$(get phone http://172.30.3.10/cgi-bin/ip)"
VPS6=$(on vps ip -6 -o addr show scope global | sed -n 's/.*inet6 \(fd30:3:[^/]*\).*/\1/p' | head -1)
check "all traffic: the site sees the address of the VPS (IPv6)" "$VPS6" "$(get phone 'http://[fd30:3::10]/cgi-bin/ip')"
check "all traffic: the home network is reachable too" 192.168.222.3 "$(get phone http://192.168.222.10/cgi-bin/ip)"

post /forwards -d name=web -d proto=tcp -d port=8080 -d target=custom -d address=192.168.222.10 -d target_port=80 >/dev/null
post /forwards -d name=game -d proto=both -d port=27000-27010 -d target=10.8.0.4 >/dev/null
on phone socat UDP-LISTEN:27005,fork,reuseaddr EXEC:cat &
sleep 0.5
udp() { echo hi | on visitor socat -t1 - UDP:172.30.1.2:27005,sourceport=4000,reuseaddr 2>/dev/null || true; }
check "forwarding: a visitor reaches the home service" 192.168.222.3 "$(get visitor http://172.30.1.2:8080/cgi-bin/ip)"
check "forwarding: a large file arrives complete" 5000000 "$(on visitor curl -s -m 10 http://172.30.1.2:8080/big | wc -c)"
check "forwarding: a VPN device can use the public address too" 192.168.222.3 "$(get phone http://172.30.1.2:8080/cgi-bin/ip)"
check "forwarding: UDP range to a device" hi "$(udp)"
check "forwarding: other ports stay closed" "unreachable" "$(get visitor http://172.30.1.2:8081/ 1)"
on vps httpd -p 81 -h /www
check "forwarding: ports of the server are protected" 422 \
	"$(post /forwards -o /dev/null -w '%{http_code}' -d name=x -d proto=tcp -d port=81 -d target=10.8.0.4)"
RULE=$(post / | sed -n 's/.*id="rule-edit-\([A-Z0-9]*\)".*/\1/p' | tail -1)
post "/forwards/$RULE/enabled" -d enabled=false >/dev/null
check "forwarding: disabling a rule cuts open connections" "" "$(udp)"

on phone curl -s -m 4 -o /dev/null -c /tmp/jar -d password=lab-password http://10.8.0.1:51821/login || true
check "panel: a VPN device can log in" 200 "$(on phone curl -s -m 4 -o /dev/null -w '%{http_code}' -b /tmp/jar http://10.8.0.1:51821/ || true)"
on visitor ip route add 10.8.0.1 via 172.30.1.2
# Without the firewall: it must be the socket that refuses. Port 82 shows that the
# packets do get to the VPN address.
on vps nft delete table inet wgpanel_host
on vps httpd -p 10.8.0.1:82 -h /www
check "panel: control, the VPN address is routed from outside" 172.30.1.5 "$(get visitor http://10.8.0.1:82/cgi-bin/ip)"
check "panel: closed from outside, even at the VPN address" unreachable "$(get visitor http://10.8.0.1:51821/login 1)"
check "panel: closed at the public address" unreachable "$(get visitor http://172.30.1.2:51821/login 1)"
on vps nft -f /host.nft

ID=$(post / | sed -n 's/.*id="edit-\([A-Z0-9]*\)".*/\1/p' | head -1)
post "/peers/$ID/enabled" -d enabled=false >/dev/null
check "gateway disabled: the home network is closed" "unreachable" "$(get phone http://192.168.222.10/cgi-bin/ip 1)"
check "gateway disabled: the route is gone from the VPS" "" "$(on vps ip route show 192.168.222.0/24)"
post "/peers/$ID/enabled" -d enabled=true >/dev/null
# The server has forgotten the session and the address of the gateway, so only the
# gateway can start a handshake. That takes about 15 seconds, until it notices that
# its data gets no reply. The ping makes sure that there is such data.
on lxc ping -c 40 -W1 10.8.0.1 >/dev/null 2>&1 &
n=0; r="unreachable"
while [ $n -lt 40 ] && [ "$r" != 192.168.222.3 ]; do sleep 1; r=$(get phone http://192.168.222.10/cgi-bin/ip 1); n=$((n + 1)); done
check "gateway enabled again: the connection is back" 192.168.222.3 "$r"
on lxc wg-quick down wg0 >/dev/null 2>&1
check "wg-quick down removes the gateway rules" "" "$(on lxc nft list tables)"
exit $FAILED
