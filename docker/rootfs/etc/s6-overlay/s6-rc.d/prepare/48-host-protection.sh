#!/command/with-contenv bash
# shellcheck shell=bash

# Previously generated hosts survive container upgrades. Insert the optional
# include in the first managed server block before nginx starts serving them.
[ -s /etc/nginx/conf.d/include/protection-server.conf ] || return 0

enable_host_protection() {
	local file tmp
	local directive='include /etc/nginx/conf.d/include/protection-server[.]conf;'
	for file in /data/nginx/{proxy_host,redirection_host,dead_host}/*.conf; do
		[[ -f "$file" && ! -L "$file" && "${file##*/}" =~ ^[0-9]+[.]conf$ ]] || continue
		if grep -Fqx "  $directive" "$file"; then
			continue
		fi
		if ! grep -q '^# ---' "$file" || ! grep -qx 'server {' "$file"; then
			log_error "Unrecognized host template in $file. Re-save the host to enable protection."
			continue
		fi
		tmp=$(mktemp "$file.XXXXXX")
		awk -v directive="$directive" '
			{ print }
			!added && $0 == "server {" { print "  " directive; added=1 }
		' "$file" > "$tmp"
		chmod --reference="$file" "$tmp"
		chown --reference="$file" "$tmp"
		mv -f "$tmp" "$file"
		log_info "Enabled protection include in $file"
	done
}
enable_host_protection
