import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { certbotPins } from "../lib/certbot.js";
import error from "../lib/error.js";
import { failedStatus, renewalMode, withRenewalLock } from "../lib/renewal.js";

test("Force SSL exempts only the ACME token path, including real challenge tokens", () => {
	const file = new URL("../../docker/rootfs/etc/nginx/conf.d/include/force-ssl.conf", import.meta.url);
	const pattern = readFileSync(file, "utf8").match(/if \(\$uri ~ "([^"]+)"/)[1];
	const token = new RegExp(pattern.replaceAll("\\\\", "\\"));
	for (const name of ["test-challenge", "q6YqThL0vD_2-9-7p"]) {
		assert.ok(token.test(`/.well-known/acme-challenge/${name}`));
	}
	for (const path of ["/", "/a", "/xwell-known/acme-challenge/a", "/.well-known/acme-challenge/a/b"]) {
		assert.ok(!token.test(path));
	}
});

test("dry runs select staging and renewal locks release after failure", async () => {
	assert.equal(renewalMode(true), "--dry-run");
	assert.equal(renewalMode(false), "--force-renewal");
	await withRenewalLock(7, async () => {
		await assert.rejects(withRenewalLock(7, () => {}), /already running/);
	});
	await assert.rejects(withRenewalLock(7, () => Promise.reject(new Error("failed"))));
	assert.equal(await withRenewalLock(7, () => 42), 42);
});

test("a failed renewal preserves last success and never stores private exceptions", () => {
	const previous = { last_success: new Date(0).toISOString() };
	const attempt = new Date(1000).toISOString();
	const status = failedStatus(previous, attempt, new Error("private exception"), 2000);
	assert.equal(status.last_success, previous.last_success);
	assert.equal(status.last_attempt, attempt);
	assert.equal(status.next_try, new Date(2000).toISOString());
	assert.doesNotMatch(status.last_error, /private/);
	assert.equal(failedStatus(null, attempt, new error.ValidationError("public hint"), 2000).last_error, "public hint");
});

test("plugin installs retain the base Certbot pins and fail on an incomplete stack", () => {
	const stack = ["certbot", "acme", "cryptography", "pyOpenSSL", "josepy", "cffi", "certbot-dns-cloudflare"];
	const installed = stack.map((pkg) => `${pkg}==1.0`);
	assert.deepEqual(certbotPins(installed.join("\n")), installed);
	assert.throws(() => certbotPins("certbot==1.0"), /Missing/);
});
