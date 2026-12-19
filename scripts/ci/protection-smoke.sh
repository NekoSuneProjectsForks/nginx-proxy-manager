#!/bin/bash
set -euo pipefail

# MaxMind's synthetic test databases, never included in the image. They go where
# npm-geoip-update would put downloads, so the image has to find them by itself.
dir=$(mktemp -d)
name="npm-check-$$"
cleanup() {
	docker logs "$name" || true
	docker rm -fv "$name" >/dev/null || true
}
trap cleanup EXIT
testdata=https://raw.githubusercontent.com/maxmind/MaxMind-DB/a8e055abd49b91043f32f2494c39ebfbf0b54d08/test-data
mkdir -p "$dir/data/nginx/proxy_host" "$dir/data/geoip" "$dir/data/blocklists"
printf '# saved copy\n192.0.2.0/24\n' >"$dir/data/blocklists/firehol.txt"
curl -fsSL --retry 3 "$testdata/GeoIP2-Country-Test.mmdb" -o "$dir/data/geoip/GeoLite2-Country.mmdb"
curl -fsSL --retry 3 "$testdata/GeoLite2-ASN-Test.mmdb" -o "$dir/data/geoip/GeoLite2-ASN.mmdb"
sha256sum -c - <<SUMS
fc12d6470b35b70bd3e4534dd433d3e262a6c73f7682f85c344e832d4190f02b  $dir/data/geoip/GeoLite2-Country.mmdb
a0f9e8614ad582ba1af3eeb18ead666f73ad6e4cbd5280f80d5d4d95bbe6c3f1  $dir/data/geoip/GeoLite2-ASN.mmdb
SUMS
# Only the isolated test listener trusts a synthetic client address from loopback.
# Simulate a file written by upstream before the protection include existed.
cat >"$dir/data/nginx/proxy_host/1.conf" <<'CONF'
# ------------------------------------------------------------
# shop.example.com, www.example.com, *.private.example.org
# ------------------------------------------------------------
server {
	listen 127.0.0.1:8090;
	server_name shop.example.com www.example.com *.private.example.org;
	set_real_ip_from 127.0.0.1;
	real_ip_header X-Test-Address;
	access_log /data/logs/smoke_access.log proxy;
	location / { root /app/frontend; }
	location ^~ /.well-known/acme-challenge/ { return 204; }
}
CONF
# A host as older versions generated it: startup has to add the PROXY protocol listeners itself.
cat >"$dir/data/nginx/proxy_host/2.conf" <<'CONF'
# ------------------------------------------------------------
# pp.example.com
# ------------------------------------------------------------
server {
  listen 80;
  listen [::]:80;
  server_name pp.example.com;
  access_log /data/logs/smoke_access.log proxy;
  location / { root /app/frontend; }
}
CONF
docker run -d --pull=never --name "$name" --network none \
	-v "$dir/data:/data" -v /etc/letsencrypt \
	-e NPM_TRUSTED_PROXIES=loopback -e NPM_PROXY_PROTOCOL=true -e IP_RANGES_FETCH_ENABLED=false -e DISABLE_IPV6=true \
	-e NPM_GEOIP_BLOCK=JP -e NPM_GEOIP_BLOCK_ASN=AS1221 -e 'NPM_GEOIP_HOSTS=shop.example.com,*.private.example.org' \
	-e NPM_RATE_LIMIT=1 -e NPM_RATE_LIMIT_BURST=1 -e NPM_CONN_LIMIT=10 -e NPM_AUTOBAN=true -e NPM_AUTOBAN_THRESHOLD=2 \
	-e NPM_BLOCK_SCANNERS=true -e NPM_BLOCKLISTS=firehol -e NPM_WAF=block -e NPM_WAF_HOSTS=shop.example.com "$1"
docker exec "$name" curl -fsS --retry 60 --retry-all-errors --retry-delay 1 http://127.0.0.1:81/api/ | grep -q '"OK"'
docker exec "$name" nginx -t
check() {
	local actual
	# 000: connection closed without an answer (blocked or banned)
	actual=$(docker exec "$name" curl -sS -o /dev/null -w '%{http_code}' -H "Host: $2" -H "X-Test-Address: $3" "http://127.0.0.1:8090/${4:-index.html}" || true)
	echo "$2 $3 got $actual, expected $1"
	[[ "$actual" == "$1" ]]
}
check 403 shop.example.com 2001:218::1
check 200 www.example.com 2001:218::1
check 403 a.private.example.org 2001:218::1
# The two country denials must not autoban this address from the public alias.
check 200 www.example.com 2001:218::1
check 200 shop.example.com 2a02:d3c0::1
check 204 shop.example.com 2001:218::1 .well-known/acme-challenge/test
# 1.128.0.0/11 is AS1221 in the ASN test database and has no country
check 403 shop.example.com 1.128.0.1
check 200 www.example.com 1.128.0.1
# Every request is tagged in the access log
docker exec "$name" grep -qF '"/index.html" [Client 2001:218::1]' /data/logs/smoke_access.log
docker exec "$name" grep -F '[Client 2001:218::1]' /data/logs/smoke_access.log | grep -qF '[Geo JP -]'
docker exec "$name" grep -F '[Client 1.128.0.1]' /data/logs/smoke_access.log | grep -qF '[Geo - AS1221]'
# A burst on a separate address exhausts its allowance.
docker exec "$name" bash -ec '
	for i in 1 2 3 4; do
		curl -sS -o /dev/null -w "%{http_code}\n" -H "Host: shop.example.com" -H "X-Test-Address: 2a02:d3c0::2" http://127.0.0.1:8090/index.html
	done
' | grep -x 429

# WAF (ModSecurity + OWASP CRS) on shop.example.com only. Each check uses its own address so
# rate limits and autoban don't interfere.
sqli='index.html?id=1%27%20OR%201%3D1--'
check 403 shop.example.com 2a02:d3c0:10::1 "$sqli"
check 200 shop.example.com 2a02:d3c0:11::1 index.html
# www.example.com is an alias in the same server block, but not in NPM_WAF_HOSTS
check 200 www.example.com 2a02:d3c0:12::1 "$sqli"
# The scope follows nginx's host, not the Host header: an absolute request line for the
# protected name with an unprotected Host header must still be inspected
actual=$(docker exec "$name" curl -sS -o /dev/null -w '%{http_code}' --request-target "http://shop.example.com/$sqli" \
	-H 'Host: www.example.com' -H 'X-Test-Address: 2a02:d3c0:13::1' http://127.0.0.1:8090/)
echo "absolute-form shop.example.com with Host www.example.com got $actual, expected 403"
[[ "$actual" == 403 ]]
# Blocked requests are in the audit log, without request headers
docker exec "$name" grep -q 'id "949110"' /data/logs/modsecurity_audit.log
if docker exec "$name" grep -qi 'X-Test-Address' /data/logs/modsecurity_audit.log; then
	echo "Audit log contains request headers" >&2
	exit 1
fi

# PROXY protocol port: the client address comes from the PROXY header of the trusted sender
# (loopback here, like Tailscale Funnel --proxy-protocol on the same machine)
proxied() {
	docker exec "$name" bash -c '
		exec 3<>/dev/tcp/127.0.0.1/8080
		printf "PROXY TCP4 %s 127.0.0.1 40000 8080\r\nGET %s HTTP/1.0\r\nHost: pp.example.com\r\n\r\n" "$1" "$2" >&3
		head -n 1 <&3 | tr -d "\r"
	' _ "$1" "$2" || true
}
docker exec "$name" grep -qF 'proxy-protocol-http[.]conf' /data/nginx/proxy_host/2.conf
actual=$(proxied 203.0.113.9 /index.html)
echo "PROXY protocol 203.0.113.9 got '$actual'"
[[ "$actual" == "HTTP/1.1 200 OK" ]]
docker exec "$name" grep -qF '[Client 203.0.113.9]' /data/logs/smoke_access.log
# Scanner probes are refused, and with autoban one probe bans the address everywhere
actual=$(proxied 198.51.100.7 /.env)
echo "PROXY protocol probe got '$actual'"
[[ "$actual" == "HTTP/1.1 403 Forbidden" ]]
actual=$(proxied 198.51.100.7 /index.html)
echo "banned address got '$actual', expected no answer"
[[ -z "$actual" ]]
# Plain port 80 still serves direct clients
actual=$(docker exec "$name" curl -sS -o /dev/null -w '%{http_code}' -H 'Host: pp.example.com' http://127.0.0.1/index.html)
echo "direct port 80 got $actual"
[[ "$actual" == 200 ]]

# Blocklists: networks from the saved list copy are refused on every host
check 000 www.example.com 192.0.2.5

# IPv6 bans cover the whole /64: two errors from two addresses ban a third one
check 404 www.example.com 2a02:d3c0:20::1 missing-page
check 404 www.example.com 2a02:d3c0:20::2 missing-page
# (rate limits come before bans in nginx, so let the 1 request/s allowance refill first)
sleep 2
check 000 www.example.com 2a02:d3c0:20::99
docker exec "$name" npm-protect bans | grep -F '2a02:d3c0:20:0::/64'
docker exec "$name" grep -F 'ban	2a02:d3c0:20:0::/64' /data/logs/autoban.log
docker exec "$name" npm-protect unban 2a02:d3c0:20::5 | grep -F 'unbanned 2a02:d3c0:20:0::/64'
sleep 2
check 200 www.example.com 2a02:d3c0:20::99

# Bans survive a restart (saved every 10 seconds)
sleep 12
docker restart "$name" >/dev/null
docker exec "$name" curl -fsS --retry 60 --retry-all-errors --retry-delay 1 http://127.0.0.1:81/api/ | grep -q '"OK"'
docker exec "$name" npm-protect bans | grep -F '198.51.100.7'
actual=$(proxied 198.51.100.7 /index.html)
echo "banned address after restart got '$actual', expected no answer"
[[ -z "$actual" ]]
