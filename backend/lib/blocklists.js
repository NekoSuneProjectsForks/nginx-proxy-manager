import { createHash } from "node:crypto";
import fs from "node:fs";
import { isIP } from "node:net";
import path from "node:path";

// Known-bad address lists for NPM_BLOCKLISTS. Requests from these networks are refused
// (connection closed) on every host, like NPM_BLOCKED_IPS.
export const BLOCKLISTS = {
	// Spamhaus DROP: networks run by spammers and cybercriminals ("Don't Route Or Peer")
	spamhaus: [
		{ url: "https://www.spamhaus.org/drop/drop_v4.json", format: "spamhaus-json" },
		{ url: "https://www.spamhaus.org/drop/drop_v6.json", format: "spamhaus-json" },
	],
	// FireHOL level 1: Spamhaus DROP, DShield top attackers, Feodo botnet C&C and unrouted space
	firehol: [{ url: "https://iplists.firehol.org/files/firehol_level1.netset", format: "plain" }],
};

const MAX_ENTRIES = 500000;
const MAX_BYTES = 20 * 1024 * 1024;

// Never blocked, whatever a list says: LAN, Docker, Tailscale/CGNAT, loopback, link-local,
// multicast and other special-use space. FireHOL level 1 lists "bogons" such as 10.0.0.0/8,
// which would otherwise lock out your own network.
const SPECIAL = [
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"224.0.0.0/3",
	"::/8",
	"64:ff9b::/96",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
];

function v6ToBig(address) {
	if (address.includes(".")) return null;
	let parts;
	const double = address.split("::");
	if (double.length > 2) return null;
	if (double.length === 2) {
		const head = double[0] ? double[0].split(":") : [];
		const tail = double[1] ? double[1].split(":") : [];
		const fill = 8 - head.length - tail.length;
		if (fill < 1) return null;
		parts = [...head, ...Array(fill).fill("0"), ...tail];
	} else {
		parts = address.split(":");
	}
	if (parts.length !== 8 || parts.some((p) => !/^[0-9a-f]{1,4}$/i.test(p))) return null;
	return parts.reduce((acc, p) => (acc << 16n) | BigInt(Number.parseInt(p, 16)), 0n);
}

/**
 * "203.0.113.7/24" -> { family: 4, bits: 32, network: BigInt, prefix: 24 } with the host bits
 * cleared, or null when it isn't a valid address or CIDR range.
 */
export function parseCidr(value) {
	const [address, prefixText, extra] = String(value).trim().split("/");
	const family = isIP(address);
	if (!family || extra !== undefined || address.includes("%")) return null;
	const bits = family === 4 ? 32 : 128;
	if (prefixText !== undefined && !/^\d{1,3}$/.test(prefixText)) return null;
	const prefix = prefixText === undefined ? bits : Number(prefixText);
	if (prefix < 1 || prefix > bits) return null;
	const number =
		family === 4 ? address.split(".").reduce((acc, octet) => (acc << 8n) | BigInt(octet), 0n) : v6ToBig(address);
	if (number === null) return null;
	const hostBits = BigInt(bits - prefix);
	return { family, bits, prefix, network: (number >> hostBits) << hostBits };
}

export function formatCidr({ family, network, prefix }) {
	if (family === 4) {
		const octets = [24n, 16n, 8n, 0n].map((shift) => (network >> shift) & 255n);
		return `${octets.join(".")}/${prefix}`;
	}
	const groups = [];
	for (let shift = 112n; shift >= 0n; shift -= 16n) groups.push(((network >> shift) & 0xffffn).toString(16));
	return `${groups.join(":")}/${prefix}`;
}

const special = SPECIAL.map(parseCidr);

// True when the two ranges share any address (one contains the other's start)
function overlaps(a, b) {
	if (a.family !== b.family) return false;
	const shorter = Math.min(a.prefix, b.prefix);
	const shift = BigInt(a.bits - shorter);
	return a.network >> shift === b.network >> shift;
}

export function isSpecial(cidr) {
	return special.some((range) => overlaps(range, cidr));
}

/**
 * Valid, normalised CIDRs from one downloaded list, without special-use space.
 */
export function parseList(text, format) {
	const result = [];
	for (const raw of String(text).split("\n")) {
		let value;
		if (format === "spamhaus-json") {
			if (!raw.trim()) continue;
			try {
				value = JSON.parse(raw).cidr;
			} catch {
				continue;
			}
			if (typeof value !== "string") continue;
		} else {
			value = raw
				.replace(/[#;].*$/, "")
				.trim()
				.split(/\s+/)[0];
			if (!value) continue;
		}
		const cidr = parseCidr(value);
		if (cidr && !isSpecial(cidr)) result.push(formatCidr(cidr));
	}
	return result;
}

/**
 * NPM_BLOCKLISTS: comma separated names (spamhaus, firehol) and https:// URLs of plain lists
 * (one IP or CIDR per line, # or ; comments). Throws on anything else.
 */
export function blocklistSources(value) {
	const lists = [];
	const seen = new Set();
	for (const entry of String(value || "").split(",")) {
		const item = entry.trim();
		if (!item) throw new Error("NPM_BLOCKLISTS has an empty entry");
		let list;
		if (BLOCKLISTS[item.toLowerCase()]) {
			list = { name: item.toLowerCase(), sources: BLOCKLISTS[item.toLowerCase()] };
		} else {
			let url;
			try {
				url = new URL(item);
			} catch {
				url = null;
			}
			if (url?.protocol !== "https:" || url.username || url.password) {
				throw new Error(
					`NPM_BLOCKLISTS: '${item}' is not one of ${Object.keys(BLOCKLISTS).join(", ")} or an https:// URL`,
				);
			}
			const name = `url-${createHash("sha256").update(url.toString()).digest("hex").slice(0, 12)}`;
			list = { name, sources: [{ url: url.toString(), format: "plain" }] };
		}
		if (!seen.has(list.name)) lists.push(list);
		seen.add(list.name);
	}
	return lists;
}

export function renderGeo(cidrs) {
	const unique = [...new Set(cidrs)].sort();
	return `# Generated from NPM_BLOCKLISTS (see backend/lib/blocklists.js). Do not edit.\n${unique.map((c) => `${c} 1;`).join("\n")}${unique.length ? "\n" : ""}`;
}

function readCache(cacheDir, name) {
	try {
		return fs
			.readFileSync(path.join(cacheDir, `${name}.txt`), "utf8")
			.split("\n")
			.filter((line) => line && !line.startsWith("#"));
	} catch {
		return null;
	}
}

/**
 * Writes the nginx geo entries from the lists downloaded earlier (startup, no network).
 * Always writes outFile, empty when nothing is cached yet, because nginx needs it to exist.
 */
export function renderFromCache(env, cacheDir, outFile) {
	const lists = blocklistSources(env.NPM_BLOCKLISTS);
	const cidrs = [];
	const missing = [];
	for (const list of lists) {
		const cached = readCache(cacheDir, list.name);
		if (cached) cidrs.push(...cached);
		else missing.push(list.name);
	}
	const text = renderGeo(cidrs);
	const changed = !fs.existsSync(outFile) || fs.readFileSync(outFile, "utf8") !== text;
	if (changed) fs.writeFileSync(outFile, text);
	return { entries: text.split("\n").length - 2, missing, changed };
}

/**
 * Downloads every configured list. A list that fails keeps its previous copy.
 * Returns what renderFromCache returns, plus the lists that failed.
 */
export async function updateBlocklists(env, cacheDir, outFile, fetchImpl = fetch) {
	const lists = blocklistSources(env.NPM_BLOCKLISTS);
	fs.mkdirSync(cacheDir, { recursive: true });
	const failed = [];
	for (const list of lists) {
		try {
			const cidrs = [];
			for (const source of list.sources) {
				const res = await fetchImpl(source.url, {
					headers: { "User-Agent": "nginx-proxy-manager" },
					signal: AbortSignal.timeout(60000),
				});
				if (!res.ok) throw new Error(`HTTP ${res.status} from ${source.url}`);
				const text = await res.text();
				if (text.length > MAX_BYTES) throw new Error(`${source.url} is larger than 20 MB`);
				cidrs.push(...parseList(text, source.format));
			}
			// An empty or huge result is a broken download, not a real list
			if (!cidrs.length) throw new Error("no addresses in the download");
			if (cidrs.length > MAX_ENTRIES) throw new Error(`more than ${MAX_ENTRIES} entries`);
			const file = path.join(cacheDir, `${list.name}.txt`);
			const header = `# ${list.sources.map((s) => s.url).join(" ")} ${new Date().toISOString()}\n`;
			fs.writeFileSync(`${file}.tmp`, `${header}${cidrs.join("\n")}\n`);
			fs.renameSync(`${file}.tmp`, file);
		} catch (err) {
			failed.push(`${list.name}: ${err.message}`);
		}
	}
	return { ...renderFromCache(env, cacheDir, outFile), failed };
}
