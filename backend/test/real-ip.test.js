import assert from "node:assert/strict";
import { test } from "node:test";
import { proxyProtocolConfig, realIpConfig, TRUSTED_GROUPS } from "../lib/real-ip.js";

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

test("named groups cover Cloudflare, Tailscale, LAN/Docker and loopback without listing ranges", () => {
	const config = realIpConfig({
		NPM_TRUSTED_PROXIES: "Cloudflare, tailscale, private, 192.0.2.12",
		NPM_REAL_IP_HEADER: "X-Forwarded-For",
	});
	const lines = config.trim().split("\n");
	assert.equal(lines.at(-1), "real_ip_header X-Forwarded-For;");
	for (const range of [
		"173.245.48.0/20",
		"2606:4700::/32",
		"100.64.0.0/10",
		"fd7a:115c:a1e0::/48",
		"172.16.0.0/12",
		"192.0.2.12",
	]) {
		assert.ok(lines.includes(`set_real_ip_from ${range};`), range);
	}
	assert.ok(!config.includes("127.0.0.0/8"));
	// Listed twice, trusted once
	const twice = realIpConfig({ NPM_TRUSTED_PROXIES: "loopback,127.0.0.0/8,loopback" });
	assert.equal(twice.match(/127\.0\.0\.0\/8/g).length, 1);
	// None of the groups is an all-networks range
	for (const range of Object.values(TRUSTED_GROUPS).flat()) assert.doesNotMatch(range, /\/0$/);
	assert.throws(() => realIpConfig({ NPM_TRUSTED_PROXIES: "cloudflair" }));
	assert.equal(realIpConfig({ NPM_TRUSTED_PROXIES: " None " }), realIpConfig({ NPM_TRUSTED_PROXIES: "none" }));
});

test("PROXY protocol takes the client address from the trusted sender only, on its own ports", () => {
	assert.equal(proxyProtocolConfig({}), null);
	assert.equal(proxyProtocolConfig({ NPM_PROXY_PROTOCOL: "false" }), null);
	const env = { NPM_PROXY_PROTOCOL: "true", NPM_TRUSTED_PROXIES: "100.101.102.103,loopback" };
	assert.deepEqual(realIpConfig(env).trim().split("\n"), [
		"set_real_ip_from 100.101.102.103;",
		"set_real_ip_from 127.0.0.0/8;",
		"set_real_ip_from ::1;",
		"real_ip_header proxy_protocol;",
	]);
	const files = proxyProtocolConfig(env);
	assert.equal(files.http, "listen 8080 proxy_protocol;\nlisten [::]:8080 proxy_protocol;\n");
	assert.equal(files.https, "listen 8443 ssl proxy_protocol;\nlisten [::]:8443 ssl proxy_protocol;\n");
	assert.ok(files.server.includes("listen 8443 ssl proxy_protocol default_server;"));
	assert.ok(files.server.includes("ssl_reject_handshake on;"));
	// Certificates can still be issued through the PROXY protocol ports
	assert.ok(files.server.includes("include conf.d/include/letsencrypt-acme-challenge.conf;"));

	// Without a trusted sender anyone could claim any address
	assert.throws(() => realIpConfig({ NPM_PROXY_PROTOCOL: "true" }), /NPM_TRUSTED_PROXIES/);
	assert.throws(
		() => realIpConfig({ NPM_PROXY_PROTOCOL: "true", NPM_TRUSTED_PROXIES: "none" }),
		/NPM_TRUSTED_PROXIES/,
	);
	assert.throws(() => realIpConfig({ ...env, NPM_REAL_IP_HEADER: "X-Forwarded-For" }), /NPM_REAL_IP_HEADER/);
	assert.throws(() => proxyProtocolConfig({ ...env, NPM_ADMIN_PORT: "8443" }), /NPM_ADMIN_PORT/);
	assert.throws(() => realIpConfig({ NPM_REAL_IP_HEADER: "X_Real_IP" }));
});
