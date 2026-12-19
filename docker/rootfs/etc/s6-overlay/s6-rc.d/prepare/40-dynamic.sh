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

# Header nginx reads the real visitor IP from, for requests from trusted proxies
# (private ranges and the Cloudflare/CloudFront ranges in ip_ranges.conf).
REAL_IP_HEADER="${NPM_REAL_IP_HEADER:-X-Real-IP}"
if ! [[ "$REAL_IP_HEADER" =~ ^[A-Za-z0-9-]+$ ]]; then
	log_fatal "NPM_REAL_IP_HEADER must be a header name like CF-Connecting-IP or X-Forwarded-For"
fi
echo "real_ip_header ${REAL_IP_HEADER};" > /etc/nginx/conf.d/include/real-ip-header.conf
log_info "Real visitor IP read from: ${REAL_IP_HEADER}"
