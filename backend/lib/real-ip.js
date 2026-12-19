import { isIP } from "node:net";

// Named groups for NPM_TRUSTED_PROXIES, so common setups don't need a list of ranges.
// Cloudflare publishes its edge ranges at https://www.cloudflare.com/ips (unchanged since 2023).
export const TRUSTED_GROUPS = {
	cloudflare: [
		"173.245.48.0/20",
		"103.21.244.0/22",
		"103.22.200.0/22",
		"103.31.4.0/22",
		"141.101.64.0/18",
		"108.162.192.0/18",
		"190.93.240.0/20",
		"188.114.96.0/20",
		"197.234.240.0/22",
		"198.41.128.0/17",
		"162.158.0.0/15",
		"104.16.0.0/13",
		"104.24.0.0/14",
		"172.64.0.0/13",
		"131.0.72.0/22",
		"2400:cb00::/32",
		"2606:4700::/32",
		"2803:f800::/32",
		"2405:b500::/32",
		"2405:8100::/32",
		"2a06:98c0::/29",
		"2c0f:f248::/32",
	],
	// Tailscale node addresses (CGNAT range and the Tailscale IPv6 prefix)
	tailscale: ["100.64.0.0/10", "fd7a:115c:a1e0::/48"],
	// LAN and Docker networks, e.g. cloudflared, Tailscale or another proxy in a container next to NPM
	private: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"],
	// A proxy on the same machine (Tailscale Serve/Funnel on the host with network_mode: host)
	loopback: ["127.0.0.0/8", "::1"],
};

// Extra listeners for proxies that send the PROXY protocol (HAProxy, Tailscale Funnel
// --proxy-protocol, nginx stream on a VPS, Cloudflare Spectrum). 80/443 stay plain.
export const PROXY_PROTOCOL_PORTS = { http: 8080, https: 8443 };

const isTrue = (value) => /^(1|true|yes|on)$/i.test(`${value ?? ""}`.trim());

export function proxyProtocolEnabled(env) {
	return isTrue(env.NPM_PROXY_PROTOCOL);
}

function trustedPeers(peers) {
	const result = [];
	for (const entry of peers.split(",")) {
		const peer = entry.trim();
		const group = TRUSTED_GROUPS[peer.toLowerCase()];
		if (group) {
			result.push(...group);
			continue;
		}
		const [address, prefix, extra] = peer.split("/");
		const family = isIP(address);
		if (
			!family ||
			address.includes("%") ||
			extra !== undefined ||
			(prefix !== undefined && (!/^[1-9][0-9]{0,2}$/.test(prefix) || Number(prefix) > (family === 4 ? 32 : 128)))
		) {
			throw new Error(
				`NPM_TRUSTED_PROXIES requires none, or a comma-separated list of proxy IPs, CIDRs and ${Object.keys(TRUSTED_GROUPS).join(", ")}`,
			);
		}
		result.push(peer);
	}
	return [...new Set(result)];
}

export function realIpConfig(env) {
	const proxyProtocol = proxyProtocolEnabled(env);
	const peers = env.NPM_TRUSTED_PROXIES;
	let header = env.NPM_REAL_IP_HEADER || "X-Real-IP";
	if (proxyProtocol) {
		if (!peers || peers.trim().toLowerCase() === "none") {
			throw new Error("NPM_PROXY_PROTOCOL needs NPM_TRUSTED_PROXIES: the address of the proxy that sends it");
		}
		if (env.NPM_REAL_IP_HEADER) {
			throw new Error(
				"NPM_REAL_IP_HEADER can't be used with NPM_PROXY_PROTOCOL; the address comes from the PROXY header",
			);
		}
		header = "proxy_protocol";
	}
	if (header !== "proxy_protocol" && !/^[A-Za-z0-9-]+$/.test(header)) {
		throw new Error("Invalid NPM_REAL_IP_HEADER");
	}
	if (peers?.trim().toLowerCase() === "none")
		return "# Direct connections only. Ignore forwarded client addresses.\n";

	const lines = [];
	if (!peers) {
		// Preserve existing deployments when no explicit trust policy was requested.
		lines.push(
			"set_real_ip_from 10.0.0.0/8;",
			"set_real_ip_from 172.16.0.0/12;",
			"set_real_ip_from 192.168.0.0/16;",
			"include /etc/nginx/conf.d/include/ip_ranges[.]conf;",
		);
	} else {
		for (const peer of trustedPeers(peers)) lines.push(`set_real_ip_from ${peer};`);
	}
	lines.push(`real_ip_header ${header};`);
	return `${lines.join("\n")}\n`;
}

/**
 * Files for NPM_PROXY_PROTOCOL, or null when it is off:
 *   http / https: listen lines included by every generated host (templates/_listen.conf)
 *   server:       catch-all for the new ports (http level), answering only ACME challenges
 */
export function proxyProtocolConfig(env) {
	if (!proxyProtocolEnabled(env)) return null;
	const { http, https } = PROXY_PROTOCOL_PORTS;
	const admin = Number(env.NPM_ADMIN_PORT || 81);
	if (admin === http || admin === https) {
		throw new Error(`NPM_PROXY_PROTOCOL uses ports ${http} and ${https}; move NPM_ADMIN_PORT elsewhere`);
	}
	// 50-ipv6.sh comments out the [::] lines when DISABLE_IPV6 is set
	return {
		http: `listen ${http} proxy_protocol;\nlisten [::]:${http} proxy_protocol;\n`,
		https: `listen ${https} ssl proxy_protocol;\nlisten [::]:${https} ssl proxy_protocol;\n`,
		server: `# Unknown names on the PROXY protocol ports: only certificate challenges are answered.
server {
	listen ${http} proxy_protocol default_server;
	listen [::]:${http} proxy_protocol default_server;
	listen ${https} ssl proxy_protocol default_server;
	listen [::]:${https} ssl proxy_protocol default_server;
	server_name _;
	access_log /data/logs/fallback_http_access.log standard;
	include conf.d/include/ssl-ciphers.conf;
	ssl_reject_handshake on;
	include /etc/nginx/conf.d/include/protection-server[.]conf;
	include conf.d/include/letsencrypt-acme-challenge.conf;
	location / {
		return 444;
	}
}
`,
	};
}
