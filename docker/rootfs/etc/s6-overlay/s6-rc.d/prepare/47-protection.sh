#!/command/with-contenv bash
# shellcheck shell=bash

set -e

# Optional protection for every proxy / redirection / 404 host, configured with env vars.
# Nothing is generated (and hosts behave as before) unless one of these is set:
#
#   NPM_RATE_LIMIT           requests per second per visitor IP, e.g. "20" (Layer 7 flood protection)
#   NPM_RATE_LIMIT_BURST     extra requests allowed in a burst before 429 (default: 2x the rate)
#   NPM_CONN_LIMIT           max open connections per visitor IP, e.g. "50" (slowloris-style attacks)
#   NPM_TRUSTED_IPS          IPs/CIDRs never limited or blocked (your LAN, monitoring), comma separated
#   NPM_BLOCKED_IPS          IPs/CIDRs that are always refused, comma separated
#   NPM_GEOIP_DB             path to a MaxMind GeoLite2-Country .mmdb, e.g. /data/geoip/GeoLite2-Country.mmdb
#   NPM_GEOIP_BLOCK          country codes to refuse, e.g. "CN,RU"      (needs NPM_GEOIP_DB)
#   NPM_GEOIP_ALLOW          only these countries get in, e.g. "GB,US"  (needs NPM_GEOIP_DB; wins over BLOCK)
#   NPM_GEOIP_HOSTS          optional exact domains or *.example.com to apply the country policy to
#   NPM_AUTOBAN              "true": ban IPs that get too many error answers (404 scans, 403, 429, ...)
#   NPM_AUTOBAN_THRESHOLD    error answers allowed per window before a ban (default 30)
#   NPM_AUTOBAN_WINDOW       window in seconds (default 60)
#   NPM_AUTOBAN_TIME         ban length in seconds (default 3600)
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
GEOIP_MODULE_FILE="/etc/nginx/modules/npm-geoip2.conf"
LUA_CONF_FILE="/etc/nginx/lua/npm_protect_conf.lua"
WAF_MODULE_FILE="/etc/nginx/modules/npm-modsecurity.conf"
WAF_RULES_FILE="/etc/nginx/modsec/npm-waf.conf"
rm -f "$HTTP_FILE" "$SERVER_FILE" "$GEOIP_MODULE_FILE" "$LUA_CONF_FILE" "$WAF_MODULE_FILE" "$WAF_RULES_FILE"

if [[ -z "${NPM_BLOCKED_IPS:-}${NPM_GEOIP_HOSTS:-}${NPM_GEOIP_ALLOW:-}${NPM_GEOIP_BLOCK:-}${NPM_RATE_LIMIT:-}${NPM_CONN_LIMIT:-}${NPM_AUTOBAN:-}${NPM_BOT_CHALLENGE:-}${NPM_WAF:-}${NPM_WAF_PARANOIA:-}${NPM_WAF_HOSTS:-}" ]]; then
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
# Requests from trusted IPs get an empty key, which limit_req/limit_conn don't count
HTTP+="map \"\$npm_trusted:\$npm_acme\" \$npm_limit_key {\n\t\"0:0\" \$binary_remote_addr;\n\tdefault \"\";\n}\n"
ENABLED=0
SCOPED_GEO=false

if [ -n "${NPM_BLOCKED_IPS:-}" ]; then
	HTTP+="geo \$npm_blocked_raw {\n\tdefault 0;\n"
	validated_list="$(ip_list NPM_BLOCKED_IPS "$NPM_BLOCKED_IPS")" || log_fatal "Invalid NPM_BLOCKED_IPS"
	while read -r ip; do [ -n "$ip" ] && HTTP+="\t${ip} 1;\n"; done <<< "$validated_list"
	HTTP+="}\n"
	HTTP+="map \"\$npm_blocked_raw:\$npm_trusted\" \$npm_blocked {\n\t\"1:0\" 1;\n\tdefault 0;\n}\n"
	# 444 closes the connection without an answer
	SERVER+="if (\$npm_blocked) {\n\treturn 444;\n}\n"
	ENABLED=1
	log_info "Blocked IPs: ${NPM_BLOCKED_IPS}"
fi

if [ -n "${NPM_GEOIP_HOSTS:-}" ] && [ -z "${NPM_GEOIP_BLOCK:-}${NPM_GEOIP_ALLOW:-}" ]; then
	log_fatal "NPM_GEOIP_HOSTS requires NPM_GEOIP_BLOCK or NPM_GEOIP_ALLOW"
fi
if [ -n "${NPM_GEOIP_BLOCK:-}${NPM_GEOIP_ALLOW:-}" ]; then
	if [ -z "${NPM_GEOIP_DB:-}" ] || [ ! -f "${NPM_GEOIP_DB}" ]; then
		log_fatal "Country filtering requires NPM_GEOIP_DB pointing at a readable GeoLite2-Country .mmdb file"
	elif [ ! -f /usr/lib/nginx/modules/ngx_http_geoip2_module.so ]; then
		log_fatal "Country filtering requires the HTTP GeoIP2 module"
	else
		if ! [[ "$NPM_GEOIP_DB" =~ ^/[a-zA-Z0-9_./-]+$ ]]; then
			log_fatal "NPM_GEOIP_DB must be a plain absolute path"
		fi
		if [ ! -f /etc/nginx/modules/ngx_http_geoip2_module.conf ]; then
			echo "load_module /usr/lib/nginx/modules/ngx_http_geoip2_module.so;" > "$GEOIP_MODULE_FILE"
		fi
		HTTP+="geoip2 ${NPM_GEOIP_DB} {\n\tauto_reload 24h;\n\t\$npm_country country iso_code;\n}\n"
		if [ -n "${NPM_GEOIP_HOSTS:-}" ]; then
			SCOPED_GEO=true
			# Match the requested hostname, including individual aliases within one NPM host.
			HTTP+="map \$host \$npm_geo_scope {\n\thostnames;\n\tdefault 0;\n"
			entries="$(host_map_entries NPM_GEOIP_HOSTS "$NPM_GEOIP_HOSTS")" || log_fatal "Invalid NPM_GEOIP_HOSTS"
			HTTP+="${entries//$'\t'/\\t}\n}\n"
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
		HTTP+="map \"\$npm_country_blocked:\$npm_trusted:\$npm_acme\" \$npm_geo_blocked {\n\t\"1:0:0\" 1;\n\tdefault 0;\n}\n"
		if [ -n "${NPM_GEOIP_HOSTS:-}" ]; then
			HTTP+="map \"\$npm_geo_scope:\$npm_geo_blocked\" \$npm_geo_denied {\n\t\"1:1\" 1;\n\tdefault 0;\n}\n"
			SERVER+="if (\$npm_geo_denied) {\n\treturn 403;\n}\n"
		else
			SERVER+="if (\$npm_geo_blocked) {\n\treturn 403;\n}\n"
		fi
		ENABLED=1
	fi
fi

if [ -n "${NPM_RATE_LIMIT:-}" ]; then
	positive_int NPM_RATE_LIMIT "$NPM_RATE_LIMIT"
	BURST="${NPM_RATE_LIMIT_BURST:-$((NPM_RATE_LIMIT * 2))}"
	positive_int NPM_RATE_LIMIT_BURST "$BURST"
	HTTP+="limit_req_zone \$npm_limit_key zone=npm_req:20m rate=${NPM_RATE_LIMIT}r/s;\n"
	SERVER+="limit_req zone=npm_req burst=${BURST} nodelay;\nlimit_req_status 429;\n"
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
	AB_THRESHOLD="${NPM_AUTOBAN_THRESHOLD:-30}"
	AB_WINDOW="${NPM_AUTOBAN_WINDOW:-60}"
	AB_TIME="${NPM_AUTOBAN_TIME:-3600}"
	positive_int NPM_AUTOBAN_THRESHOLD "$AB_THRESHOLD"
	positive_int NPM_AUTOBAN_WINDOW "$AB_WINDOW"
	positive_int NPM_AUTOBAN_TIME "$AB_TIME"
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
	autoban_threshold = ${AB_THRESHOLD:-30},
	autoban_window = ${AB_WINDOW:-60},
	autoban_time = ${AB_TIME:-3600},
	autoban_statuses = { [400] = true, [401] = true, [403] = true, [404] = true, [405] = true, [429] = true, [444] = true },
	challenge_hosts = ${CHALLENGE_HOSTS},
	challenge_difficulty = ${DIFFICULTY:-4},
	challenge_ttl = 86400,
}
LUA
	umask 022
	HTTP+="lua_shared_dict npm_protect 20m;\nlua_package_path \"/etc/nginx/lua/?.lua;;\";\n"
	# The nginx master also runs as the configured PUID when privileges are dropped.
	chown "${PUID:-0}:${PGID:-0}" "$LUA_CONF_FILE"
	HTTP+="init_by_lua_block {\n\trequire(\"npm_protect\")\n}\n"
	SERVER+="access_by_lua_block {\n\trequire(\"npm_protect\").access()\n}\n"
	SERVER+="log_by_lua_block {\n\trequire(\"npm_protect\").log()\n}\n"
	ENABLED=1
fi

if [ "$ENABLED" = "1" ]; then
	printf '# Generated at startup from NPM_* protection env vars. Do not edit.\n%b' "$HTTP" > "$HTTP_FILE"
	printf '# Generated at startup from NPM_* protection env vars. Do not edit.\n%b' "$SERVER" > "$SERVER_FILE"
fi
