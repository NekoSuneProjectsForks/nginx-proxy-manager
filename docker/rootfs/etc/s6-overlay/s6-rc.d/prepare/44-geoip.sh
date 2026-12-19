#!/command/with-contenv bash
# shellcheck shell=bash

set -e

# MaxMind GeoIP databases: downloaded with your own MaxMind account, or files you put in
# /data/geoip yourself. Whatever is found tags every request with the visitor's country and
# network, for access logs, optional headers to your apps, and the country/network blocking
# in 47-protection.sh.
#
#   NPM_MAXMIND_ACCOUNT_ID / NPM_MAXMIND_LICENSE_KEY / NPM_MAXMIND_EDITIONS
#                       download and keep databases up to date (see /usr/bin/npm-geoip-update)
#   NPM_GEOIP_DB        optional path to your own country (or city) .mmdb; overrides /data/geoip
#   NPM_GEOIP_HEADERS   "true": send X-GeoIP-Country, X-GeoIP-City, X-GeoIP-ASN and X-GeoIP-ASN-Org
#                       to proxied apps (clients can't set these themselves)
#
# nginx variables: $npm_country (ISO code), $npm_city, $npm_asn, $npm_asn_org and $npm_geo_tag
# ("JP AS2516", or "-" for unknown parts), which the access logs end with as [Geo ...].

GEOIP_DIR="/data/geoip"
GEOIP_HTTP_FILE="/etc/nginx/conf.d/include/geoip-http.conf"
GEOIP_HEADERS_FILE="/etc/nginx/conf.d/include/geoip-headers.conf"
GEOIP_MODULE_FILE="/etc/nginx/modules/npm-geoip2.conf"
rm -f "$GEOIP_HTTP_FILE" "$GEOIP_HEADERS_FILE" "$GEOIP_MODULE_FILE"

if [ -n "${NPM_MAXMIND_ACCOUNT_ID:-}${NPM_MAXMIND_LICENSE_KEY:-}${NPM_MAXMIND_LICENSE_KEY__FILE:-}" ]; then
	log_info 'MaxMind GeoIP databases ...'
	mkdir -p "$GEOIP_DIR"
	# Download only what is missing, so restarts work offline and don't use up the download
	# limit; the backend checks for newer databases every 12 hours.
	set +e
	/usr/bin/npm-geoip-update --if-missing
	status=$?
	set -e
	case "$status" in
		0) ;;
		2) log_fatal "Invalid MaxMind settings (see the message above)" ;;
		*) log_error "MaxMind download failed; using the databases already in ${GEOIP_DIR}, if any" ;;
	esac
fi

first_file() {
	local file
	for file in "$@"; do
		if [ -f "$file" ] && [ -s "$file" ]; then
			echo "$file"
			return 0
		fi
	done
}

if [ -n "${NPM_GEOIP_DB:-}" ]; then
	if ! [[ "$NPM_GEOIP_DB" =~ ^/[a-zA-Z0-9_./-]+$ ]]; then
		log_fatal "NPM_GEOIP_DB must be a plain absolute path"
	fi
	[ -f "$NPM_GEOIP_DB" ] || log_error "NPM_GEOIP_DB ${NPM_GEOIP_DB} not found"
fi
GEOIP_COUNTRY_DB="$(first_file "${NPM_GEOIP_DB:-}" \
	"$GEOIP_DIR/GeoIP2-Country.mmdb" "$GEOIP_DIR/GeoLite2-Country.mmdb" \
	"$GEOIP_DIR/GeoIP2-City.mmdb" "$GEOIP_DIR/GeoLite2-City.mmdb")"
GEOIP_CITY_DB="$(first_file "$GEOIP_DIR/GeoIP2-City.mmdb" "$GEOIP_DIR/GeoLite2-City.mmdb")"
GEOIP_ASN_DB="$(first_file "$GEOIP_DIR/GeoLite2-ASN.mmdb")"
# 47-protection.sh uses the country database through NPM_GEOIP_DB
if [ -z "${NPM_GEOIP_DB:-}" ] && [ -n "$GEOIP_COUNTRY_DB" ]; then
	NPM_GEOIP_DB="$GEOIP_COUNTRY_DB"
fi

HTTP="# Generated at startup from MaxMind settings and /data/geoip (see 44-geoip.sh). Do not edit.\n"
if [ -n "${GEOIP_COUNTRY_DB}${GEOIP_CITY_DB}${GEOIP_ASN_DB}" ]; then
	if [ ! -f /usr/lib/nginx/modules/ngx_http_geoip2_module.so ]; then
		log_error "GeoIP databases found, but this image has no GeoIP2 module; not tagging requests"
		# (country/network blocking then stops startup in 47-protection.sh, naming the module)
		GEOIP_COUNTRY_DB=""
		GEOIP_CITY_DB=""
		GEOIP_ASN_DB=""
	elif [ ! -f /etc/nginx/modules/ngx_http_geoip2_module.conf ]; then
		echo "load_module /usr/lib/nginx/modules/ngx_http_geoip2_module.so;" > "$GEOIP_MODULE_FILE"
	fi
fi

TAG_CC="-"
TAG_AS="-"
HEADERS=""
# auto_reload picks up downloaded updates (they replace the file) within the hour
if [ -n "$GEOIP_COUNTRY_DB" ]; then
	HTTP+="geoip2 ${GEOIP_COUNTRY_DB} {\n\tauto_reload 60m;\n\t\$npm_country country iso_code;\n"
	# A city database used for countries too is opened once
	if [ "$GEOIP_CITY_DB" = "$GEOIP_COUNTRY_DB" ]; then
		HTTP+="\t\$npm_city city names en;\n"
	fi
	HTTP+="}\n"
	HTTP+="map \$npm_country \$npm_geo_cc {\n\t\"\" \"-\";\n\tdefault \$npm_country;\n}\n"
	TAG_CC="\$npm_geo_cc"
	HEADERS+="proxy_set_header X-GeoIP-Country \$npm_country;\n"
	log_info "GeoIP country: ${GEOIP_COUNTRY_DB}"
fi
if [ -n "$GEOIP_CITY_DB" ]; then
	if [ "$GEOIP_CITY_DB" != "$GEOIP_COUNTRY_DB" ]; then
		HTTP+="geoip2 ${GEOIP_CITY_DB} {\n\tauto_reload 60m;\n\t\$npm_city city names en;\n}\n"
	fi
	HEADERS+="proxy_set_header X-GeoIP-City \$npm_city;\n"
	log_info "GeoIP city: ${GEOIP_CITY_DB}"
fi
if [ -n "$GEOIP_ASN_DB" ]; then
	HTTP+="geoip2 ${GEOIP_ASN_DB} {\n\tauto_reload 60m;\n\t\$npm_asn autonomous_system_number;\n\t\$npm_asn_org autonomous_system_organization;\n}\n"
	HTTP+="map \$npm_asn \$npm_geo_as {\n\t\"\" \"-\";\n\tdefault AS\$npm_asn;\n}\n"
	TAG_AS="\$npm_geo_as"
	HEADERS+="proxy_set_header X-GeoIP-ASN \$npm_asn;\nproxy_set_header X-GeoIP-ASN-Org \$npm_asn_org;\n"
	log_info "GeoIP network (ASN): ${GEOIP_ASN_DB}"
fi
# Always defined: the access log formats end with [Geo $npm_geo_tag]
HTTP+="map \$host \$npm_geo_tag {\n\tdefault \"${TAG_CC} ${TAG_AS}\";\n}\n"
printf '%b' "$HTTP" > "$GEOIP_HTTP_FILE"

if [ "$(is_true "${NPM_GEOIP_HEADERS:-}")" = '1' ]; then
	if [ -z "$HEADERS" ]; then
		log_error "NPM_GEOIP_HEADERS is on, but there is no GeoIP database; no headers sent"
	else
		printf '# Generated at startup (see 44-geoip.sh). Do not edit.\n%b' "$HEADERS" > "$GEOIP_HEADERS_FILE"
		log_info "GeoIP headers sent to proxied apps"
	fi
fi
