import assert from "node:assert/strict";
import { test } from "node:test";
import { realIpConfig } from "../lib/real-ip.js";

test("direct mode ignores forwarded addresses, existing installs keep legacy trust", () => {
	const legacy = realIpConfig({});
	assert.ok(legacy.includes("set_real_ip_from 172.16.0.0/12;"));
	assert.ok(legacy.includes("ip_ranges[.]conf;"));
	assert.ok(legacy.includes("real_ip_header X-Real-IP;"));
	assert.doesNotMatch(realIpConfig({ NPM_TRUSTED_PROXIES: "none" }), /set_real_ip_from|real_ip_header/);
});

test("only explicitly trusted proxies may supply the chosen real-IP header", () => {
	const config = realIpConfig({
		NPM_TRUSTED_PROXIES: "192.0.2.12, 2001:db8::/48",
		NPM_REAL_IP_HEADER: "CF-Connecting-IP",
	});
	assert.deepEqual(config.trim().split("\n"), [
		"set_real_ip_from 192.0.2.12;",
		"set_real_ip_from 2001:db8::/48;",
		"real_ip_header CF-Connecting-IP;",
	]);
	for (const input of [
		"0.0.0.0/0",
		"::/0",
		"::/129",
		"192.0.2.1/33",
		"192.0.2.1;",
		"192.0.2.1/8/8",
		"fe80::1%eth0",
		"10.0.0.1,",
		"invalid",
	]) {
		assert.throws(() => realIpConfig({ NPM_TRUSTED_PROXIES: input }));
	}
	assert.throws(() => realIpConfig({ NPM_REAL_IP_HEADER: "X-Real-IP;" }));
});
