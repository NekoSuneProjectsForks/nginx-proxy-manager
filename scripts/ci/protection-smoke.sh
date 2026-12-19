#!/bin/bash
set -euo pipefail

# MaxMind's synthetic test database, never included in the image.
dir=$(mktemp -d)
name="npm-check-$$"
cleanup() {
	docker logs "$name" || true
	docker rm -fv "$name" >/dev/null || true
}
trap cleanup EXIT
curl -fsSL --retry 3 https://raw.githubusercontent.com/maxmind/MaxMind-DB/a8e055abd49b91043f32f2494c39ebfbf0b54d08/test-data/GeoIP2-Country-Test.mmdb -o "$dir/country.mmdb"
echo "fc12d6470b35b70bd3e4534dd433d3e262a6c73f7682f85c344e832d4190f02b  $dir/country.mmdb" | sha256sum -c -
mkdir -p "$dir/data/nginx/custom"
# Only the isolated test listener trusts a synthetic client address from loopback.
cat >"$dir/data/nginx/custom/http_top.conf" <<'CONF'
server {
	listen 127.0.0.1:8080;
	server_name shop.example.com www.example.com *.private.example.org;
	set_real_ip_from 127.0.0.1;
	real_ip_header X-Test-Address;
	include /etc/nginx/conf.d/include/protection-server.conf;
	location / { root /app/frontend; }
	location ^~ /.well-known/acme-challenge/ { return 204; }
}
CONF
docker run -d --pull=never --name "$name" --network none \
	-v "$dir/data:/data" -v /etc/letsencrypt -v "$dir/country.mmdb:/country.mmdb:ro" \
	-e IP_RANGES_FETCH_ENABLED=false -e DISABLE_IPV6=true \
	-e NPM_GEOIP_DB=/country.mmdb -e NPM_GEOIP_BLOCK=JP -e 'NPM_GEOIP_HOSTS=shop.example.com,*.private.example.org' \
	-e NPM_RATE_LIMIT=1 -e NPM_RATE_LIMIT_BURST=1 -e NPM_CONN_LIMIT=10 -e NPM_AUTOBAN=true "$1"
docker exec "$name" curl -fsS --retry 60 --retry-all-errors --retry-delay 1 http://127.0.0.1:81/api/ | grep -q '"OK"'
docker exec "$name" nginx -t
check() {
	local actual
	actual=$(docker exec "$name" curl -sS -o /dev/null -w '%{http_code}' -H "Host: $2" -H "X-Test-Address: $3" "http://127.0.0.1:8080/${4:-index.html}")
	echo "$2 $3 got $actual, expected $1"
	[[ "$actual" == "$1" ]]
}
check 403 shop.example.com 2001:218::1
check 200 www.example.com 2001:218::1
check 403 a.private.example.org 2001:218::1
check 200 shop.example.com 2a02:d3c0::1
check 204 shop.example.com 2001:218::1 .well-known/acme-challenge/test
