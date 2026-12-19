#!/command/with-contenv bash
# shellcheck shell=bash

set -e

# Optional protection for every proxy / redirection / 404 host, configured with env vars.
# Nothing is generated (and hosts behave as before) unless one of these is set:
#
#   NPM_RATE_LIMIT           requests per second per visitor IP, e.g. "20" (Layer 7 flood protection)
#   NPM_RATE_LIMIT_BURST     extra requests allowed in a burst before 429 (default: 2x the rate)
#   NPM_CONN_LIMIT           max open connections per visitor IP, e.g. "50" (slowloris-style attacks)
#   NPM_LOGIN_RATE_LIMIT     login attempts (POSTs to login/sign-in/token paths) per minute per IP, e.g. "10"
#   NPM_LOGIN_RATE_LIMIT_BURST  extra attempts allowed in a burst (default 5)
#   NPM_CLIENT_TIMEOUT       seconds a client may take to send headers or body, or between reads of
#                            the answer, e.g. "15" (Slowloris / slow POST / slow read)
#   NPM_BLOCK_SCANNERS       "true": refuse vulnerability scanners and exploit probes (/.env, /.git,
#                            path traversal, Log4Shell, sqlmap/nikto/nuclei..., TRACE). With
#                            NPM_AUTOBAN one probe bans the IP straight away
#   NPM_TRUSTED_IPS          IPs/CIDRs never limited or blocked (your LAN, monitoring), comma separated
#   NPM_BLOCKED_IPS          IPs/CIDRs that are always refused, comma separated
#   NPM_BLOCKLISTS           known-bad address lists, refused like NPM_BLOCKED_IPS: "spamhaus", "firehol"
#                            and/or https:// URLs of plain IP lists. Downloaded by the backend every
#                            NPM_BLOCKLISTS_INTERVAL hours (default 6) into /data/blocklists
#   NPM_GEOIP_BLOCK          country codes to refuse, e.g. "CN,RU"      (needs a country database)
#   NPM_GEOIP_ALLOW          only these countries get in, e.g. "GB,US"  (needs a country database; wins over BLOCK)
#   NPM_GEOIP_BLOCK_ASN      networks (AS numbers) to refuse, e.g. "14061,16509" (needs GeoLite2-ASN)
#   NPM_GEOIP_HOSTS          optional exact domains or *.example.com to apply the country/network policy to
#                            (databases: see 44-geoip.sh; NPM_GEOIP_DB still overrides the country database)
#   NPM_AUTOBAN              "true": ban IPs that get too many error answers (404 scans, 403, 429, ...)
#   NPM_AUTOBAN_THRESHOLD    error answers allowed per window before a ban (default 30)
#   NPM_AUTOBAN_WINDOW       window in seconds (default 60)
#   NPM_AUTOBAN_TIME         first ban length in seconds (default 3600); repeat offenders get 24x, then 168x
#   NPM_AUTOBAN_MAX_TIME     longest ban in seconds (default 604800, a week)
#                            Bans survive restarts (/data/nginx/autoban) and are logged to
#                            /data/logs/autoban.log. List or lift them with `npm-protect`.
#
# IPv6 visitors are limited and banned per /64 network: one home or server connection gets a
# whole /64, so per-address limits are trivial to dodge.
#   NPM_BOT_CHALLENGE        "all", or comma separated domains ("*.example.com" allowed): visitors
#                            solve a JavaScript proof-of-work once a day before reaching the site
#   NPM_BOT_CHALLENGE_DIFFICULTY  leading zero hex digits to find, 3-6 (default 4, ~1s on a phone)
#   NPM_WAF                  "block" or "detect": ModSecurity with the OWASP Core Rule Set. "detect"
#                            only writes what would be blocked to /data/logs/modsecurity_audit.log
#   NPM_WAF_PARANOIA         CRS paranoia level 1-4 (default 1; higher catches more, with more false positives)
#   NPM_WAF_HOSTS            optional exact domains or *.example.com to apply the WAF to
#
# Rule exclusions for the WAF go in /data/nginx/custom/modsecurity_before.conf (runtime `ctl:`
# exclusions, before the rule set) and modsecurity_after.conf (`SecRuleRemoveById` and friends).
# Private/LAN addresses and Let's Encrypt HTTP challenges are never country-blocked.
# Uses the real visitor IP, so set NPM_REAL_IP_HEADER behind Cloudflare first.



HTTP_FILE="/etc/nginx/conf.d/include/protection-http.conf"
SERVER_FILE="/etc/nginx/conf.d/include/protection-server.conf"
LUA_CONF_FILE="/etc/nginx/lua/npm_protect_conf.lua"
WAF_MODULE_FILE="/etc/nginx/modules/npm-modsecurity.conf"
WAF_RULES_FILE="/etc/nginx/modsec/npm-waf.conf"
rm -f /etc/nginx/conf.d/include/blocklist-geo.conf
rm -f "$HTTP_FILE" "$SERVER_FILE" "$LUA_CONF_FILE" "$WAF_MODULE_FILE" "$WAF_RULES_FILE"

if [[ -z "${NPM_BLOCKED_IPS:-}${NPM_BLOCKLISTS:-}${NPM_GEOIP_HOSTS:-}${NPM_GEOIP_ALLOW:-}${NPM_GEOIP_BLOCK:-}${NPM_GEOIP_BLOCK_ASN:-}${NPM_RATE_LIMIT:-}${NPM_CONN_LIMIT:-}${NPM_LOGIN_RATE_LIMIT:-}${NPM_CLIENT_TIMEOUT:-}${NPM_BLOCK_SCANNERS:-}${NPM_AUTOBAN:-}${NPM_BOT_CHALLENGE:-}${NPM_WAF:-}${NPM_WAF_PARANOIA:-}${NPM_WAF_HOSTS:-}" ]]; then
	return 0
fi
log_info 'Protection settings ...'

# Prints validated IPs/CIDRs from a comma separated list, one per line; stops on anything else
ip_list() {
	local name="$1" value="$2" ip
	IFS=',' read -ra _ips <<< "$value"
	for ip in "${_ips[@]}"; do
		ip="$(echo "$ip" | tr -d '[:space:]')"
		[ -z "$ip" ] && continue
		if ! [[ "$ip" =~ ^[0-9a-fA-F:.]+(/[0-9]{1,3})?$ ]]; then
			log_fatal "${name}: '${ip}' is not an IP address or CIDR range"
		fi
		echo "$ip"
	done
}

# Prints validated 2-letter country codes, upper case, one per line
country_list() {
	local name="$1" value="$2" cc
	[[ "$value" != *$'\n'* && "$value" != *, ]] || log_fatal "Invalid country list"
	IFS=',' read -ra _ccs <<< "$value"
	for cc in "${_ccs[@]}"; do
		cc="$(echo "$cc" | tr -d '[:space:]' | tr '[:lower:]' '[:upper:]')"
		[ -n "$cc" ] || log_fatal "Empty country code"
		if ! [[ "$cc" =~ ^[A-Z]{2}$ ]]; then
			log_fatal "${name}: '${cc}' is not a 2-letter country code"
		fi
		echo "$cc"
	done
}

# Prints `map $host` entries ("\tname 1;") for validated exact domains or *.example.com wildcards
host_map_entries() {
	local name="$1" value="$2" host label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
	[[ "$value" != *$'\n'* && "$value" != *, ]] || log_fatal "Invalid ${name} list"
	IFS=',' read -ra _hosts <<< "$value"
	for host in "${_hosts[@]}"; do
		host="${host,,}"
		host="${host#"${host%%[![:space:]]*}"}"
		host="${host%"${host##*[![:space:]]}"}"
		if (( ${#host} > 253 )) || ! [[ "$host" =~ ^(\*\.)?${label}(\.${label})+$ ]]; then
			log_fatal "${name} expects domains such as app.example.com or *.example.org"
		fi
		printf '\t%s 1;\n' "$host"
	done
}

# Prints validated AS numbers ("AS" prefix optional), one per line
asn_list() {
	local name="$1" value="$2" asn
	[[ "$value" != *$'\n'* && "$value" != *, ]] || log_fatal "Invalid ${name} list"
	IFS=',' read -ra _asns <<< "$value"
	for asn in "${_asns[@]}"; do
		asn="$(echo "$asn" | tr -d '[:space:]' | tr '[:lower:]' '[:upper:]')"
		asn="${asn#AS}"
		if ! [[ "$asn" =~ ^[1-9][0-9]{0,9}$ ]]; then
			log_fatal "${name}: '${asn}' is not an AS number"
		fi
		echo "$asn"
	done
}

positive_int() {
	local name="$1" value="$2"
	if ! [[ "$value" =~ ^[1-9][0-9]*$ ]]; then
		log_fatal "${name} must be a whole number above 0 (got '${value}')"
	fi
}

HTTP=""
SERVER=""

# Trusted IPs: never limited or blocked
HTTP+="geo \$npm_trusted {\n\tdefault 0;\n\t127.0.0.1/32 1;\n\t::1/128 1;\n"
validated_list="$(ip_list NPM_TRUSTED_IPS "${NPM_TRUSTED_IPS:-}")" || log_fatal "Invalid NPM_TRUSTED_IPS"
while read -r ip; do [ -n "$ip" ] && HTTP+="\t${ip} 1;\n"; done <<< "$validated_list"
HTTP+="}\n"
# Let's Encrypt HTTP-01 challenges must never be blocked, or renewals fail
HTTP+="map \$uri \$npm_acme {\n\t~^/[.]well-known/acme-challenge/[A-Za-z0-9_-]+\$ 1;\n\tdefault 0;\n}\n"
# The client for limits: the IPv4 address, or the first 8 bytes (the /64) of an IPv6 address
HTTP+="map \$binary_remote_addr \$npm_client_net {\n\t\"~(?s)^(?<npm_net64>.{8}).{8}\$\" \$npm_net64;\n\tdefault \$binary_remote_addr;\n}\n"
# Requests from trusted IPs get an empty key, which limit_req/limit_conn don't count
HTTP+="map \"\$npm_trusted:\$npm_acme\" \$npm_limit_key {\n\t\"0:0\" \$npm_client_net;\n\tdefault \"\";\n}\n"
ENABLED=0
SCOPED_GEO=false
LIMIT_REQ=0
SCANNER_BAN=false

if [ -n "${NPM_BLOCKED_IPS:-}${NPM_BLOCKLISTS:-}" ]; then
	HTTP+="geo \$npm_blocked_raw {\n\tdefault 0;\n"
	validated_list="$(ip_list NPM_BLOCKED_IPS "${NPM_BLOCKED_IPS:-}")" || log_fatal "Invalid NPM_BLOCKED_IPS"
	while read -r ip; do [ -n "$ip" ] && HTTP+="\t${ip} 1;\n"; done <<< "$validated_list"
	if [ -n "${NPM_BLOCKLISTS:-}" ]; then
		# The copies downloaded earlier; the backend refreshes them shortly after start
		mkdir -p /data/blocklists
		chown "${PUID:-0}:${PGID:-0}" /data/blocklists
		BLOCKLIST_SUMMARY="$(node --input-type=module -e '
			import { renderFromCache } from "/app/lib/blocklists.js";
			const result = renderFromCache(process.env, process.argv[1], process.argv[2]);
			const missing = result.missing.length ? `, downloading ${result.missing.join(", ")} after start` : "";
			console.log(`${result.entries} networks${missing}`);
		' /data/blocklists /etc/nginx/conf.d/include/blocklist-geo.conf)" || log_fatal "Invalid NPM_BLOCKLISTS"
		chown "${PUID:-0}:${PGID:-0}" /etc/nginx/conf.d/include/blocklist-geo.conf
		HTTP+="\tinclude /etc/nginx/conf.d/include/blocklist-geo.conf;\n"
		log_info "Blocklists ${NPM_BLOCKLISTS}: ${BLOCKLIST_SUMMARY}"
	fi
	HTTP+="}\n"
	HTTP+="map \"\$npm_blocked_raw:\$npm_trusted\" \$npm_blocked {\n\t\"1:0\" 1;\n\tdefault 0;\n}\n"
	# 444 closes the connection without an answer
	SERVER+="if (\$npm_blocked) {\n\treturn 444;\n}\n"
	ENABLED=1
	[ -z "${NPM_BLOCKED_IPS:-}" ] || log_info "Blocked IPs: ${NPM_BLOCKED_IPS}"
fi

GEO_POLICY="${NPM_GEOIP_BLOCK:-}${NPM_GEOIP_ALLOW:-}${NPM_GEOIP_BLOCK_ASN:-}"
if [ -n "${NPM_GEOIP_HOSTS:-}" ] && [ -z "$GEO_POLICY" ]; then
	log_fatal "NPM_GEOIP_HOSTS requires NPM_GEOIP_BLOCK, NPM_GEOIP_ALLOW or NPM_GEOIP_BLOCK_ASN"
fi
# The databases themselves are loaded by 44-geoip.sh ($npm_country, $npm_asn, ...)
if [ -n "$GEO_POLICY" ]; then
	if [ ! -f /usr/lib/nginx/modules/ngx_http_geoip2_module.so ]; then
		log_fatal "Country and network filtering require the HTTP GeoIP2 module"
	fi
	GEO_HIT=()
	if [ -n "${NPM_GEOIP_BLOCK:-}${NPM_GEOIP_ALLOW:-}" ]; then
		if [ -z "${NPM_GEOIP_DB:-}" ] || [ ! -f "${NPM_GEOIP_DB}" ]; then
			log_fatal "Country filtering needs a country database: set NPM_MAXMIND_ACCOUNT_ID and NPM_MAXMIND_LICENSE_KEY, put GeoLite2-Country.mmdb in /data/geoip, or point NPM_GEOIP_DB at one"
		fi
		if ! [[ "$NPM_GEOIP_DB" =~ ^/[a-zA-Z0-9_./-]+$ ]]; then
			log_fatal "NPM_GEOIP_DB must be a plain absolute path"
		fi
		HTTP+="map \$npm_country \$npm_country_blocked {\n"
		# Unknown country (private/LAN addresses) is never blocked
		HTTP+="\t\"\" 0;\n"
		if [ -n "${NPM_GEOIP_ALLOW:-}" ]; then
			validated_list="$(country_list NPM_GEOIP_ALLOW "$NPM_GEOIP_ALLOW")" || log_fatal "Invalid NPM_GEOIP_ALLOW"
			while read -r cc; do [ -n "$cc" ] && HTTP+="\t${cc} 0;\n"; done <<< "$validated_list"
			HTTP+="\tdefault 1;\n"
			log_info "Only these countries allowed: ${NPM_GEOIP_ALLOW}"
		else
			validated_list="$(country_list NPM_GEOIP_BLOCK "$NPM_GEOIP_BLOCK")" || log_fatal "Invalid NPM_GEOIP_BLOCK"
			while read -r cc; do [ -n "$cc" ] && HTTP+="\t${cc} 1;\n"; done <<< "$validated_list"
			HTTP+="\tdefault 0;\n"
			log_info "Blocked countries: ${NPM_GEOIP_BLOCK}"
		fi
		HTTP+="}\n"
		GEO_HIT+=("npm_country_blocked")
	fi
	if [ -n "${NPM_GEOIP_BLOCK_ASN:-}" ]; then
		if [ -z "${GEOIP_ASN_DB:-}" ] || [ ! -f "${GEOIP_ASN_DB}" ]; then
			log_fatal "NPM_GEOIP_BLOCK_ASN needs GeoLite2-ASN.mmdb: add GeoLite2-ASN to NPM_MAXMIND_EDITIONS or put the file in /data/geoip"
		fi
		# Unknown networks (private/LAN addresses) are never blocked
		HTTP+="map \$npm_asn \$npm_asn_blocked {\n\tdefault 0;\n"
		validated_list="$(asn_list NPM_GEOIP_BLOCK_ASN "$NPM_GEOIP_BLOCK_ASN")" || log_fatal "Invalid NPM_GEOIP_BLOCK_ASN"
		while read -r asn; do [ -n "$asn" ] && HTTP+="\t${asn} 1;\n"; done <<< "$validated_list"
		HTTP+="}\n"
		GEO_HIT+=("npm_asn_blocked")
		log_info "Blocked networks: ${NPM_GEOIP_BLOCK_ASN}"
	fi
	if [ "${#GEO_HIT[@]}" = 2 ]; then
		HTTP+="map \"\$npm_country_blocked\$npm_asn_blocked\" \$npm_geo_hit {\n\t\"00\" 0;\n\tdefault 1;\n}\n"
		GEO_HIT=("npm_geo_hit")
	fi
	if [ -n "${NPM_GEOIP_HOSTS:-}" ]; then
		SCOPED_GEO=true
		# Match the requested hostname, including individual aliases within one NPM host.
		HTTP+="map \$host \$npm_geo_scope {\n\thostnames;\n\tdefault 0;\n"
		entries="$(host_map_entries NPM_GEOIP_HOSTS "$NPM_GEOIP_HOSTS")" || log_fatal "Invalid NPM_GEOIP_HOSTS"
		HTTP+="${entries//$'\t'/\\t}\n}\n"
	fi
	HTTP+="map \"\$${GEO_HIT[0]}:\$npm_trusted:\$npm_acme\" \$npm_geo_blocked {\n\t\"1:0:0\" 1;\n\tdefault 0;\n}\n"
	if [ -n "${NPM_GEOIP_HOSTS:-}" ]; then
		HTTP+="map \"\$npm_geo_scope:\$npm_geo_blocked\" \$npm_geo_denied {\n\t\"1:1\" 1;\n\tdefault 0;\n}\n"
		SERVER+="if (\$npm_geo_denied) {\n\treturn 403;\n}\n"
	else
		SERVER+="if (\$npm_geo_blocked) {\n\treturn 403;\n}\n"
	fi
	ENABLED=1
fi

if [ -n "${NPM_RATE_LIMIT:-}" ]; then
	positive_int NPM_RATE_LIMIT "$NPM_RATE_LIMIT"
	BURST="${NPM_RATE_LIMIT_BURST:-$((NPM_RATE_LIMIT * 2))}"
	positive_int NPM_RATE_LIMIT_BURST "$BURST"
	HTTP+="limit_req_zone \$npm_limit_key zone=npm_req:20m rate=${NPM_RATE_LIMIT}r/s;\n"
	SERVER+="limit_req zone=npm_req burst=${BURST} nodelay;\n"
	LIMIT_REQ=1
	ENABLED=1
	log_info "Rate limit: ${NPM_RATE_LIMIT} requests/s per IP (burst ${BURST})"
fi

if [ -n "${NPM_CONN_LIMIT:-}" ]; then
	positive_int NPM_CONN_LIMIT "$NPM_CONN_LIMIT"
	HTTP+="limit_conn_zone \$npm_limit_key zone=npm_conn:20m;\n"
	SERVER+="limit_conn npm_conn ${NPM_CONN_LIMIT};\nlimit_conn_status 429;\n"
	ENABLED=1
	log_info "Connection limit: ${NPM_CONN_LIMIT} per IP"
fi

# Brute force: a much lower rate for login attempts than for normal browsing
if [ -n "${NPM_LOGIN_RATE_LIMIT:-}" ]; then
	positive_int NPM_LOGIN_RATE_LIMIT "$NPM_LOGIN_RATE_LIMIT"
	LOGIN_BURST="${NPM_LOGIN_RATE_LIMIT_BURST:-5}"
	positive_int NPM_LOGIN_RATE_LIMIT_BURST "$LOGIN_BURST"
	HTTP+="map \"\$request_method:\$uri\" \$npm_login_path {\n\tdefault 0;\n"
	HTTP+="\t~*^POST:.*(/log-?in|/log-?on|/sign-?in|/auth|/session|/token|/password|/2fa|/otp|wp-login[.]php|xmlrpc[.]php) 1;\n}\n"
	HTTP+="map \"\$npm_login_path:\$npm_trusted:\$npm_acme\" \$npm_login_key {\n\t\"1:0:0\" \$npm_client_net;\n\tdefault \"\";\n}\n"
	HTTP+="limit_req_zone \$npm_login_key zone=npm_login:10m rate=${NPM_LOGIN_RATE_LIMIT}r/m;\n"
	SERVER+="limit_req zone=npm_login burst=${LOGIN_BURST} nodelay;\n"
	LIMIT_REQ=1
	ENABLED=1
	log_info "Login rate limit: ${NPM_LOGIN_RATE_LIMIT} attempts/minute per IP (burst ${LOGIN_BURST})"
fi
if [ "$LIMIT_REQ" = 1 ]; then
	SERVER+="limit_req_status 429;\n"
fi

# Slow attacks: clients that send or read very slowly to hold connections open
if [ -n "${NPM_CLIENT_TIMEOUT:-}" ]; then
	positive_int NPM_CLIENT_TIMEOUT "$NPM_CLIENT_TIMEOUT"
	if (( NPM_CLIENT_TIMEOUT < 5 || NPM_CLIENT_TIMEOUT > 300 )); then
		log_fatal "NPM_CLIENT_TIMEOUT must be between 5 and 300 seconds"
	fi
	HTTP+="client_header_timeout ${NPM_CLIENT_TIMEOUT}s;\nclient_body_timeout ${NPM_CLIENT_TIMEOUT}s;\n"
	HTTP+="send_timeout ${NPM_CLIENT_TIMEOUT}s;\nreset_timedout_connection on;\n"
	ENABLED=1
	log_info "Client timeout: ${NPM_CLIENT_TIMEOUT}s"
fi

# Vulnerability scanners and exploit probes. Only things no real visitor of a site asks for:
# secrets and version control folders, router botnet exploits, database dumps, encoded path
# traversal, Log4Shell, scanner tools that name themselves, and debugging methods.
if [ "$(is_true "${NPM_BLOCK_SCANNERS:-}")" = '1' ]; then
	HTTP+="map \$uri \$npm_probe_path {\n\tdefault 0;\n"
	HTTP+="\t~*/[.](env|git|svn|hg|bzr|aws|ssh|docker|kube|npmrc|htpasswd|ds_store)([./]|\$) 1;\n"
	HTTP+="\t~*/(wp-config[.]php|phpinfo[.]php|eval-stdin[.]php|vendor/phpunit/|boaform/|gponform/|hnap1|etc/passwd) 1;\n"
	HTTP+="\t~*[.]sql([.](gz|zip|bz2|7z))?\$ 1;\n}\n"
	HTTP+="map \$request_uri \$npm_probe_raw {\n\tdefault 0;\n"
	HTTP+="\t\"~*(%2e%2e|[.][.]%2f|%252e|[\$][{]jndi:|%24%7bjndi)\" 1;\n}\n"
	HTTP+="map \$http_user_agent \$npm_probe_ua {\n\tdefault 0;\n"
	HTTP+="\t\"~*(sqlmap|nikto|nmap|masscan|zgrab|nuclei|wpscan|dirbuster|gobuster|feroxbuster|ffuf|wfuzz|acunetix|netsparker|nessus|openvas|jaeles|whatweb|censysinspect|l9explore|l9tcpid|[\$][{]jndi:)\" 1;\n}\n"
	HTTP+="map \$request_method \$npm_probe_method {\n\tdefault 0;\n\tTRACE 1;\n\tTRACK 1;\n\tDEBUG 1;\n\tCONNECT 1;\n}\n"
	HTTP+="map \"\$npm_probe_path\$npm_probe_raw\$npm_probe_ua\$npm_probe_method:\$npm_trusted:\$npm_acme\" \$npm_scan {\n"
	HTTP+="\t~^0+: 0;\n\t~:0:0\$ 1;\n\tdefault 0;\n}\n"
	SERVER+="if (\$npm_scan) {\n\treturn 403;\n}\n"
	ENABLED=1
	log_info "Blocking vulnerability scanners and exploit probes"
fi

# WAF: ModSecurity v3 + OWASP Core Rule Set from the nginx-full base image.
# The rules are loaded once at http level and switched on in each managed host's server block,
# so a reload doesn't parse the rule set again for every host.
WAF_MODE="$(echo "${NPM_WAF:-}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
case "$WAF_MODE" in
	'' | off | false) WAF_MODE="" ;;
	block) WAF_ENGINE="On" ;;
	detect) WAF_ENGINE="DetectionOnly" ;;
	*) log_fatal "NPM_WAF must be \"block\" or \"detect\" (got '${NPM_WAF}')" ;;
esac
if [ -z "$WAF_MODE" ] && [ -n "${NPM_WAF_PARANOIA:-}${NPM_WAF_HOSTS:-}" ]; then
	log_fatal "NPM_WAF_PARANOIA and NPM_WAF_HOSTS require NPM_WAF=block or NPM_WAF=detect"
fi
if [ -n "$WAF_MODE" ]; then
	WAF_PARANOIA="${NPM_WAF_PARANOIA:-1}"
	[[ "$WAF_PARANOIA" =~ ^[1-4]$ ]] || log_fatal "NPM_WAF_PARANOIA must be 1, 2, 3 or 4"
	if [ ! -f /usr/lib/nginx/modules/ngx_http_modsecurity_module.so ] \
		|| [ ! -f /etc/nginx/modsec/modsecurity.conf ] || [ ! -d /etc/nginx/modsec/crs/rules ]; then
		log_fatal "NPM_WAF needs ModSecurity and the OWASP Core Rule Set from the ghcr.io/nekosuneprojectsforks/nginx-full base image"
	fi
	if [ ! -f /etc/nginx/modules/ngx_http_modsecurity_module.conf ]; then
		echo "load_module /usr/lib/nginx/modules/ngx_http_modsecurity_module.so;" > "$WAF_MODULE_FILE"
	fi

	# nginx decides which requests are in scope: the requested host ($host also covers absolute
	# request lines and HTTP/2), not trusted, not an ACME challenge. ModSecurity can't read nginx
	# variables, so the decision travels in the transaction id (UNIQUE_ID), which clients can't set.
	if [ -n "${NPM_WAF_HOSTS:-}" ]; then
		HTTP+="map \$host \$npm_waf_host {\n\thostnames;\n\tdefault 0;\n"
		entries="$(host_map_entries NPM_WAF_HOSTS "$NPM_WAF_HOSTS")" || log_fatal "Invalid NPM_WAF_HOSTS"
		HTTP+="${entries//$'\t'/\\t}\n}\n"
		HTTP+="map \"\$npm_waf_host:\$npm_trusted:\$npm_acme\" \$npm_waf_scope {\n\t\"1:0:0\" 1;\n\tdefault 0;\n}\n"
	else
		HTTP+="map \"\$npm_trusted:\$npm_acme\" \$npm_waf_scope {\n\t\"0:0\" 1;\n\tdefault 0;\n}\n"
	fi
	HTTP+="modsecurity_rules_file ${WAF_RULES_FILE};\n"
	HTTP+="modsecurity_transaction_id \"npm\$npm_waf_scope-\$request_id\";\n"
	SERVER+="modsecurity on;\n"

	# Audit log of blocked (or, in detect mode, would-be-blocked) requests. Headers and bodies
	# (cookies, passwords) are not logged: A = client, H = matched rules with URI, Z = end.
	WAF_AUDIT_LOG="/data/logs/modsecurity_audit.log"
	touch "$WAF_AUDIT_LOG"
	chown "${PUID:-0}:${PGID:-0}" "$WAF_AUDIT_LOG"
	chmod 640 "$WAF_AUDIT_LOG"

	WAF_CUSTOM_BEFORE=""
	WAF_CUSTOM_AFTER=""
	for custom in before after; do
		file="/data/nginx/custom/modsecurity_${custom}.conf"
		[ -e "$file" ] || continue
		[[ -f "$file" && ! -L "$file" ]] || log_fatal "${file} must be a regular file"
		[ "$custom" = before ] && WAF_CUSTOM_BEFORE="Include ${file}" || WAF_CUSTOM_AFTER="Include ${file}"
		log_info "WAF: including ${file}"
	done

	cat > "$WAF_RULES_FILE" <<MODSEC
# Generated at startup from NPM_WAF* env vars (see 47-protection.sh). Do not edit.
SecRuleEngine ${WAF_ENGINE}
Include /etc/nginx/modsec/modsecurity.conf

SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^(?:5|4(?!04))"
SecAuditLogParts AHZ
SecAuditLogType Serial
SecAuditLog ${WAF_AUDIT_LOG}

# Out of scope (other host names, NPM_TRUSTED_IPS, ACME HTTP-01 tokens): engine off
SecRule UNIQUE_ID "@beginsWith npm0-" "id:77001,phase:1,pass,nolog,t:none,ctl:ruleEngine=Off"

Include /etc/nginx/modsec/crs/crs-setup.conf
SecAction "id:900000,phase:1,pass,nolog,t:none,setvar:tx.blocking_paranoia_level=${WAF_PARANOIA}"
${WAF_CUSTOM_BEFORE}
Include /etc/nginx/modsec/crs/rules/*.conf
${WAF_CUSTOM_AFTER}
MODSEC
	ENABLED=1
	log_info "WAF: ${WAF_MODE}, paranoia level ${WAF_PARANOIA}${NPM_WAF_HOSTS:+, hosts ${NPM_WAF_HOSTS}}"
fi

# Autoban and bot challenge run in Lua (npm_protect.lua)
AUTOBAN="false"
if [ "$(is_true "${NPM_AUTOBAN:-}")" = '1' ]; then
	AUTOBAN="true"
	[ "$(is_true "${NPM_BLOCK_SCANNERS:-}")" = '1' ] && SCANNER_BAN=true
	AB_THRESHOLD="${NPM_AUTOBAN_THRESHOLD:-30}"
	AB_WINDOW="${NPM_AUTOBAN_WINDOW:-60}"
	AB_TIME="${NPM_AUTOBAN_TIME:-3600}"
	positive_int NPM_AUTOBAN_THRESHOLD "$AB_THRESHOLD"
	positive_int NPM_AUTOBAN_WINDOW "$AB_WINDOW"
	positive_int NPM_AUTOBAN_TIME "$AB_TIME"
	AB_MAX_TIME="${NPM_AUTOBAN_MAX_TIME:-604800}"
	positive_int NPM_AUTOBAN_MAX_TIME "$AB_MAX_TIME"
	(( AB_MAX_TIME >= AB_TIME )) || log_fatal "NPM_AUTOBAN_MAX_TIME must be at least NPM_AUTOBAN_TIME"
	# Saved bans (written by nginx workers) and the ban log
	mkdir -p /data/nginx/autoban
	touch /data/nginx/autoban/bans.tsv /data/logs/autoban.log
	chown -R "${PUID:-0}:${PGID:-0}" /data/nginx/autoban
	chown "${PUID:-0}:${PGID:-0}" /data/logs/autoban.log
	chmod 640 /data/logs/autoban.log
	log_info "Autoban: ${AB_THRESHOLD} error answers in ${AB_WINDOW}s bans an IP for ${AB_TIME}s"
fi
CHALLENGE_HOSTS="nil"
if [ -n "${NPM_BOT_CHALLENGE:-}" ]; then
	if [ "$(echo "$NPM_BOT_CHALLENGE" | tr '[:upper:]' '[:lower:]')" = "all" ]; then
		CHALLENGE_HOSTS="true"
	else
		CHALLENGE_HOSTS="{"
		IFS=',' read -ra _hosts <<< "$NPM_BOT_CHALLENGE"
		for h in "${_hosts[@]}"; do
			h="$(echo "$h" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
			[ -z "$h" ] && continue
			if ! [[ "$h" =~ ^(\*\.)?[a-z0-9.-]+$ ]]; then
				log_fatal "NPM_BOT_CHALLENGE: '${h}' is not a domain (use \"all\" or e.g. \"example.com,*.example.org\")"
			fi
			CHALLENGE_HOSTS+="\"${h}\","
		done
		CHALLENGE_HOSTS+="}"
	fi
	DIFFICULTY="${NPM_BOT_CHALLENGE_DIFFICULTY:-4}"
	if ! [[ "$DIFFICULTY" =~ ^[3-6]$ ]]; then
		log_fatal "NPM_BOT_CHALLENGE_DIFFICULTY must be 3, 4, 5 or 6"
	fi
	log_info "Bot challenge on: ${NPM_BOT_CHALLENGE} (difficulty ${DIFFICULTY})"
fi
if [ "$AUTOBAN" = "true" ] || [ "$CHALLENGE_HOSTS" != "nil" ]; then
	# New secret on every start: signs challenge cookies (visitors re-solve after a restart)
	LUA_SECRET="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
	umask 077
	cat > "$LUA_CONF_FILE" <<LUA
-- Generated at startup from NPM_AUTOBAN* / NPM_BOT_CHALLENGE* env vars. Do not edit.
return {
	secret = "${LUA_SECRET}",
	autoban = ${AUTOBAN},
	scoped_geo = ${SCOPED_GEO},
	scanner_ban = ${SCANNER_BAN},
	autoban_threshold = ${AB_THRESHOLD:-30},
	autoban_window = ${AB_WINDOW:-60},
	autoban_time = ${AB_TIME:-3600},
	autoban_max_time = ${AB_MAX_TIME:-604800},
	ban_file = "/data/nginx/autoban/bans.tsv",
	ban_log = "/data/logs/autoban.log",
	ban_save_interval = 10,
	autoban_statuses = { [400] = true, [401] = true, [403] = true, [404] = true, [405] = true, [429] = true, [444] = true },
	challenge_hosts = ${CHALLENGE_HOSTS},
	challenge_difficulty = ${DIFFICULTY:-4},
	challenge_ttl = 86400,
}
LUA
	umask 022
	HTTP+="lua_shared_dict npm_protect 20m;\nlua_shared_dict npm_bans 10m;\nlua_package_path \"/etc/nginx/lua/?.lua;;\";\n"
	# The nginx master also runs as the configured PUID when privileges are dropped.
	chown "${PUID:-0}:${PGID:-0}" "$LUA_CONF_FILE"
	HTTP+="init_by_lua_block {\n\trequire(\"npm_protect\")\n}\n"
	HTTP+="init_worker_by_lua_block {\n\trequire(\"npm_protect\").init_worker()\n}\n"
	# Local control socket for `npm-protect` (list and lift bans); not reachable from outside
	HTTP+="server {\n\tlisten unix:/run/nginx/npm-protect.sock;\n\taccess_log off;\n"
	HTTP+="\tlocation / {\n\t\tcontent_by_lua_block {\n\t\t\trequire(\"npm_protect\").api()\n\t\t}\n\t}\n}\n"
	SERVER+="access_by_lua_block {\n\trequire(\"npm_protect\").access()\n}\n"
	SERVER+="log_by_lua_block {\n\trequire(\"npm_protect\").log()\n}\n"
	ENABLED=1
fi

if [ "$ENABLED" = "1" ]; then
	printf '# Generated at startup from NPM_* protection env vars. Do not edit.\n%b' "$HTTP" > "$HTTP_FILE"
	printf '# Generated at startup from NPM_* protection env vars. Do not edit.\n%b' "$SERVER" > "$SERVER_FILE"
fi
