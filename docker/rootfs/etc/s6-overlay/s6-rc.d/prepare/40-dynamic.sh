#!/command/with-contenv bash
# shellcheck shell=bash

set -e

log_info 'Dynamic resolvers ...'

# Dynamically generate resolvers file, if resolver is IPv6, enclose in `[]`
# thanks @tfmm
if [ "$(is_true "${DISABLE_RESOLVER:-}")" = '0' ]; then
	if [ "$(is_true "${DISABLE_IPV6:-}")" = '1' ]; then
		echo resolver "$(awk 'BEGIN{ORS=" "} $1=="nameserver" { sub(/%.*$/,"",$2); print ($2 ~ ":")? "["$2"]": $2}' /etc/resolv.conf) ipv6=off valid=10s;" > /etc/nginx/conf.d/include/resolvers.conf
	else
		echo resolver "$(awk 'BEGIN{ORS=" "} $1=="nameserver" { sub(/%.*$/,"",$2); print ($2 ~ ":")? "["$2"]": $2}' /etc/resolv.conf) valid=10s;" > /etc/nginx/conf.d/include/resolvers.conf
	fi
fi

# Apply the trust list before enabling the selected header.
node --input-type=module -e '
	import { realIpConfig } from "/app/lib/real-ip.js";
	process.stdout.write(realIpConfig(process.env));
' > /etc/nginx/conf.d/include/real-ip-header.conf

# PROXY protocol listeners (NPM_PROXY_PROTOCOL): written only when enabled
rm -f /etc/nginx/conf.d/include/proxy-protocol-{http,https,server}.conf
node --input-type=module -e '
	import fs from "node:fs";
	import { proxyProtocolConfig } from "/app/lib/real-ip.js";
	const files = proxyProtocolConfig(process.env);
	for (const [name, text] of Object.entries(files ?? {})) {
		fs.writeFileSync(`/etc/nginx/conf.d/include/proxy-protocol-${name}.conf`, text);
	}
'
if [ -f /etc/nginx/conf.d/include/proxy-protocol-server.conf ]; then
	log_info "PROXY protocol on ports 8080 (HTTP) and 8443 (HTTPS), from ${NPM_TRUSTED_PROXIES}"
fi
