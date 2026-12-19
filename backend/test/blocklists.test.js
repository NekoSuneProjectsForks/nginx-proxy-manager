import assert from "node:assert/strict";
import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import {
	blocklistSources,
	formatCidr,
	isSpecial,
	parseCidr,
	parseList,
	renderFromCache,
	updateBlocklists,
} from "../lib/blocklists.js";

function tempDir(t) {
	const dir = fs.mkdtempSync(path.join(tmpdir(), "npm-blocklists-"));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	return dir;
}

const normalise = (value) => formatCidr(parseCidr(value));

test("addresses are validated and normalised for nginx", () => {
	assert.equal(normalise("203.0.113.77/24"), "203.0.113.0/24");
	assert.equal(normalise("198.51.100.7"), "198.51.100.7/32");
	assert.equal(normalise("2001:db8:abcd:12::1/48"), "2001:db8:abcd:0:0:0:0:0/48");
	assert.equal(normalise("2a06:98c0::/29"), "2a06:98c0:0:0:0:0:0:0/29");
	for (const bad of [
		"0.0.0.0/0",
		"::/0",
		"1.2.3.4/33",
		"1.2.3.4/8/8",
		"fe80::1%eth0",
		"300.1.1.1",
		"evil.example",
		"",
	]) {
		assert.equal(parseCidr(bad), null, bad);
	}
});

test("lists can never block LAN, Docker, Tailscale or other special-use space", () => {
	for (const range of [
		"10.0.0.0/8",
		"10.20.0.0/16",
		"0.0.0.0/8",
		"100.64.0.0/10",
		"100.101.102.103",
		"192.168.1.0/24",
		"172.17.0.1",
		"127.0.0.0/8",
		"8.0.0.0/5", // contains 10.0.0.0/8
		"fd7a:115c:a1e0::/48",
		"fe80::/10",
		"::1",
	]) {
		assert.ok(isSpecial(parseCidr(range)), range);
	}
	for (const range of ["1.10.16.0/20", "172.32.0.0/16", "100.128.0.0/16", "2001:678:254::/48"]) {
		assert.ok(!isSpecial(parseCidr(range)), range);
	}
});

test("Spamhaus JSON and plain lists (FireHOL, your own) are parsed, comments and junk skipped", () => {
	const spamhaus = [
		'{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}',
		'{"cidr":"2001:678:254::/48","sblid":"SBL697648","rir":"ripencc"}',
		'{"type":"metadata","timestamp":1734550000,"size":2,"records":2}',
		"not json",
		"",
	].join("\n");
	assert.deepEqual(parseList(spamhaus, "spamhaus-json"), ["1.10.16.0/20", "2001:678:254:0:0:0:0:0/48"]);
	const plain = [
		"# firehol_level1",
		"0.0.0.0/8",
		"10.0.0.0/8",
		"1.19.0.0/16",
		"5.42.92.7 ; DShield",
		"  198.51.100.9   # scanner",
		"192.0.2.1; drop table",
		"bogus",
	].join("\n");
	assert.deepEqual(parseList(plain, "plain"), ["1.19.0.0/16", "5.42.92.7/32", "198.51.100.9/32", "192.0.2.1/32"]);
});

test("NPM_BLOCKLISTS takes the built-in names and https URLs only", () => {
	const lists = blocklistSources(" Spamhaus, firehol ,https://lists.example.org/bad.txt,spamhaus");
	assert.deepEqual(
		lists.map((l) => l.name),
		["spamhaus", "firehol", lists[2].name],
	);
	assert.match(lists[2].name, /^url-[0-9a-f]{12}$/);
	assert.equal(lists[0].sources.length, 2);
	for (const bad of [
		"",
		"spamhaus,",
		"abuseipdb",
		"http://lists.example.org/bad.txt",
		"https://user:pass@lists.example.org/x",
		"file:///etc/passwd",
	]) {
		assert.throws(() => blocklistSources(bad), bad);
	}
});

test("downloads are cached, a failed download keeps the previous copy, and startup works offline", async (t) => {
	const dir = tempDir(t);
	const cache = path.join(dir, "cache");
	const geo = path.join(dir, "blocklist-geo.conf");
	const env = { NPM_BLOCKLISTS: "spamhaus,firehol" };
	const pages = {
		"https://www.spamhaus.org/drop/drop_v4.json": '{"cidr":"1.10.16.0/20"}\n{"cidr":"10.0.0.0/8"}\n',
		"https://www.spamhaus.org/drop/drop_v6.json": '{"cidr":"2001:678:254::/48"}\n',
		"https://iplists.firehol.org/files/firehol_level1.netset": "# x\n1.10.16.0/20\n5.42.92.0/24\n192.168.0.0/16\n",
	};
	const fetchOk = async (url) => ({ ok: true, status: 200, text: async () => pages[url] });

	// Nothing cached yet: nginx still gets a (empty) file to include
	const before = renderFromCache(env, cache, geo);
	assert.deepEqual(before.missing, ["spamhaus", "firehol"]);
	assert.equal(before.entries, 0);
	assert.ok(fs.existsSync(geo));

	const first = await updateBlocklists(env, cache, geo, fetchOk);
	assert.deepEqual(first.failed, []);
	assert.equal(first.changed, true);
	assert.equal(
		fs.readFileSync(geo, "utf8").split("\n").slice(1).join("\n"),
		"1.10.16.0/20 1;\n2001:678:254:0:0:0:0:0/48 1;\n5.42.92.0/24 1;\n",
	);
	assert.equal((await updateBlocklists(env, cache, geo, fetchOk)).changed, false);

	// FireHOL down, then an empty answer: both keep the last good copy
	const fetchDown = async (url) =>
		url.includes("firehol") ? { ok: false, status: 503, text: async () => "" } : fetchOk(url);
	const down = await updateBlocklists(env, cache, geo, fetchDown);
	assert.match(down.failed[0], /^firehol: HTTP 503/);
	assert.equal(down.changed, false);
	const fetchEmpty = async (url) =>
		url.includes("firehol") ? { ok: true, text: async () => "# empty\n" } : fetchOk(url);
	assert.match((await updateBlocklists(env, cache, geo, fetchEmpty)).failed[0], /no addresses/);
	assert.ok(fs.readFileSync(geo, "utf8").includes("5.42.92.0/24 1;"));

	// After a restart without network, the cached copies are used
	fs.rmSync(geo);
	const offline = renderFromCache(env, cache, geo);
	assert.deepEqual(offline.missing, []);
	assert.equal(offline.entries, 3);
});
