import fs from "node:fs";
import path from "node:path";
import plugins from "../certbot/dns-plugins.json" with { type: "json" };
import error from "./error.js";

export function dnsOptions(meta, file) {
	const provider = meta.dns_provider;
	if (!Object.hasOwn(plugins, provider)) throw new error.ValidationError("Unknown DNS provider");
	// Route 53 uses AWS_CONFIG_FILE and waits for the change via the AWS API.
	if (provider === "route53") return [];
	const name = plugins[provider].full_plugin_name;
	const args = [`--${name}-credentials`, file];
	const wait = meta.propagation_seconds;
	if (wait !== undefined && wait !== null && wait !== "") {
		if (!/^\d+$/.test(String(wait)) || !Number.isSafeInteger(Number(wait))) {
			throw new error.ValidationError("DNS propagation seconds must be a non-negative integer");
		}
		args.push(`--${name}-propagation-seconds`, String(Number(wait)));
	}
	return args;
}

// Called inside the Certbot queue. An older install may have only a file, so
// never unlink that fallback or replace it with a blank database value.
export async function withDnsCredentials(file, provider, stored, run) {
	const fresh = typeof stored === "string" && stored.trim() !== "";
	let credentials = stored;
	if (!fresh) {
		if (fs.existsSync(file)) {
			if (!fs.lstatSync(file).isFile()) throw new error.ValidationError("Invalid DNS credentials file");
			credentials = fs.readFileSync(file, "utf8");
		}
		if (provider !== "route53" && !credentials?.trim()) {
			throw new error.ValidationError("Missing DNS credentials. Restore the credentials file or reissue this certificate.");
		}
	}
	if (provider === "cloudflare") {
		const has = (key) => new RegExp(`^\\s*dns_cloudflare_${key}[ \\t]*=[ \\t]*[^\\s#;]`, "m").test(credentials);
		if (!has("api_token") && !(has("email") && has("api_key"))) {
			throw new error.ValidationError("Cloudflare needs dns_cloudflare_api_token or both email and API key.");
		}
	}
	if (!fresh) return run(credentials);

	fs.mkdirSync(path.dirname(file), { recursive: true });
	// A stale file may have loose permissions. Recreate it without following symlinks.
	fs.rmSync(file, { force: true });
	const fd = fs.openSync(file, "wx", 0o600);
	try {
		try {
			fs.writeFileSync(fd, credentials);
		} finally {
			fs.closeSync(fd);
		}
		return await run(credentials);
	} finally {
		fs.rmSync(file, { force: true });
	}
}
