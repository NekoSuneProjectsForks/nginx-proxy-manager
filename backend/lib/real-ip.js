import { isIP } from "node:net";

export function realIpConfig(env) {
	const header = env.NPM_REAL_IP_HEADER || "X-Real-IP";
	if (!/^[A-Za-z0-9-]+$/.test(header)) throw new Error("Invalid NPM_REAL_IP_HEADER");
	const peers = env.NPM_TRUSTED_PROXIES;
	if (peers === "none") return "# Direct connections only. Ignore forwarded client addresses.\n";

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
		for (const entry of peers.split(",")) {
			const peer = entry.trim();
			const [address, prefix, extra] = peer.split("/");
			const family = isIP(address);
			if (
				!family ||
				address.includes("%") ||
				extra !== undefined ||
				(prefix !== undefined &&
					(!/^[1-9][0-9]{0,2}$/.test(prefix) || Number(prefix) > (family === 4 ? 32 : 128)))
			) {
				throw new Error("NPM_TRUSTED_PROXIES requires none or comma-separated proxy IPs and CIDRs");
			}
			lines.push(`set_real_ip_from ${peer};`);
		}
	}
	lines.push(`real_ip_header ${header};`);
	return `${lines.join("\n")}\n`;
}
