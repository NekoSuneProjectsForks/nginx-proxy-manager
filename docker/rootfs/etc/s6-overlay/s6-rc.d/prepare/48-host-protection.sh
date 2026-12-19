#!/command/with-contenv bash
# shellcheck shell=bash

# Previously generated hosts survive container upgrades. Insert the optional includes that
# newer templates have into the managed host files before nginx starts serving them.

# insert_include <file> <ERE of the line to insert after> <file to include>
# Inserts "  include <file>;" after the first matching line, unless it is already there.
# Returns 1 when the file has no such line.
insert_include() {
	local file="$1" after="$2" directive="include $3;" tmp
	grep -Fqx "  $directive" "$file" && return 0
	grep -Eqx "$after" "$file" || return 1
	tmp=$(mktemp "$file.XXXXXX")
	awk -v after="^(${after})$" -v directive="$directive" '
		{ print }
		!added && $0 ~ after { print "  " directive; added=1 }
	' "$file" > "$tmp"
	chmod --reference="$file" "$tmp"
	chown --reference="$file" "$tmp"
	mv -f "$tmp" "$file"
	log_info "Added ${3##*/} to $file"
}

update_hosts() {
	local file
	[ -s /etc/nginx/conf.d/include/protection-server.conf ] || [ -s /etc/nginx/conf.d/include/proxy-protocol-http.conf ] || return 0
	for file in /data/nginx/{proxy_host,redirection_host,dead_host}/*.conf; do
		[[ -f "$file" && ! -L "$file" && "${file##*/}" =~ ^[0-9]+[.]conf$ ]] || continue
		if ! grep -q '^# ---' "$file" || ! grep -qx 'server {' "$file"; then
			log_error "Unrecognized host template in $file. Re-save the host to update it."
			continue
		fi
		if [ -s /etc/nginx/conf.d/include/protection-server.conf ]; then
			insert_include "$file" 'server \{' '/etc/nginx/conf.d/include/protection-server[.]conf'
		fi
		if [ -s /etc/nginx/conf.d/include/proxy-protocol-http.conf ]; then
			# After the IPv6 listen lines, which 50-ipv6.sh comments in and out
			insert_include "$file" '  #?listen [[]::[]]:80;' '/etc/nginx/conf.d/include/proxy-protocol-http[.]conf' \
				|| log_error "No port 80 listener in $file. Re-save the host to enable the PROXY protocol ports."
			# Only hosts with a certificate listen on 443
			insert_include "$file" '  #?listen [[]::[]]:443( ssl)?;' '/etc/nginx/conf.d/include/proxy-protocol-https[.]conf' || true
		fi
	done
}
update_hosts
