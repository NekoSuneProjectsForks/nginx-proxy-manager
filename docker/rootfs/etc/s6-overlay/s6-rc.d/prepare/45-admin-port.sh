#!/command/with-contenv bash
# shellcheck shell=bash

# This command reads the `NPM_ADMIN_PORT` env var and will fall
# back to 81 if this is not set or is not a number.

set -e

if [[ -z "${NPM_ADMIN_PORT:-}${NPM_ADMIN_ALLOWED_IPS:-}" ]]; then
	return 0
fi
log_info 'Admin Port ...'

NPM_ADMIN_PORT="${NPM_ADMIN_PORT:-81}"
# ensure admin port is a number
if ! [[ "$NPM_ADMIN_PORT" =~ ^[1-9][0-9]{0,4}$ ]] || (( NPM_ADMIN_PORT > 65535 )); then
	echo "WARNING: NPM_ADMIN_PORT must be a number. Defaulting to 81" >&2
	NPM_ADMIN_PORT=81
fi


# Optional admin UI allowlist. NPM_ADMIN_ALLOWED_IPS is a comma separated list of IPs or
# CIDR ranges (e.g. "192.168.1.0/24,10.8.0.0/24"); everyone else gets 403 on the admin port.
# The admin panel controls every site, so it shouldn't be open to the whole internet.
ADMIN_ALLOW_FILE="/etc/nginx/conf.d/include/admin-allow.conf"
if [ -n "${NPM_ADMIN_ALLOWED_IPS:-}" ]; then
	ALLOW_LINES=""
	IFS=',' read -ra ADMIN_IPS <<< "$NPM_ADMIN_ALLOWED_IPS"
	for ip in "${ADMIN_IPS[@]}"; do
		ip="$(echo "$ip" | tr -d '[:space:]')"
		[ -z "$ip" ] && continue
		# Only IPv4/IPv6 addresses with an optional prefix length, so nothing else can reach nginx config
		if [[ "$ip" =~ ^[0-9a-fA-F:.]+(/[0-9]{1,3})?$ ]]; then
			ALLOW_LINES="${ALLOW_LINES}allow ${ip};"$'\n'
		else
			log_fatal "NPM_ADMIN_ALLOWED_IPS: '${ip}' is not an IP address or CIDR range"
		fi
	done
	if [ -n "$ALLOW_LINES" ]; then
		printf '# Generated from NPM_ADMIN_ALLOWED_IPS\n%sallow 127.0.0.1;\ndeny all;\n' "$ALLOW_LINES" > "$ADMIN_ALLOW_FILE"
		log_info "Admin interface limited to: ${NPM_ADMIN_ALLOWED_IPS}"
	fi
fi
