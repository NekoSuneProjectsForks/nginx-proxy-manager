import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { installPlugin } from "../lib/certbot.js";
import { dnsOptions, withDnsCredentials } from "../lib/dns-challenge.js";
import utils from "../lib/utils.js";

test("DNS wait accepts zero and Active24 values but excludes Route 53", () => {
	for (const wait of [0, 600]) {
		const meta = { dns_provider: "active24", propagation_seconds: wait };
		assert.deepEqual(dnsOptions(meta, "file"), [
			"--dns-active24-credentials", "file", "--dns-active24-propagation-seconds", String(wait),
		]);
		assert.deepEqual(dnsOptions({ ...meta, dns_provider: "route53" }, "file"), []);
	}
	assert.throws(() => dnsOptions({ dns_provider: "cloudflare", propagation_seconds: -1 }, "file"));
});

test("missing and malformed Cloudflare credentials fail early, legacy files are preserved", async (t) => {
	const dir = fs.mkdtempSync(path.join(tmpdir(), "npm-dns-"));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	const file = path.join(dir, "legacy");
	await assert.rejects(withDnsCredentials(file, "cloudflare", "", assert.fail), /Missing DNS/);
	await assert.rejects(withDnsCredentials(file, "cloudflare", "dns_cloudflare_api_token = ", assert.fail), /Cloudflare needs/);
	const legacy = `dns_cloudflare_email = admin@example.org\ndns_cloudflare_api_key = ${randomUUID()}`;
	fs.writeFileSync(file, legacy);
	await withDnsCredentials(file, "cloudflare", " ", (contents) => assert.equal(contents, legacy));
	assert.equal(fs.readFileSync(file, "utf8"), legacy);
});

test("a bundled Cloudflare plugin matching Certbot needs no pip install", async (t) => {
	const previous = process.env.CERTBOT_VERSION;
	t.after(() => {
		if (previous === undefined) delete process.env.CERTBOT_VERSION;
		else process.env.CERTBOT_VERSION = previous;
	});
	process.env.CERTBOT_VERSION = "1.0";
	const pip = t.mock.method(utils, "execFile", async (_, args) => {
		assert.equal(args[0], "list");
		return ["certbot", "acme", "cryptography", "pyOpenSSL", "josepy", "certbot-dns-cloudflare"]
			.map((pkg) => `${pkg}==1.0`).join("\n");
	});
	await installPlugin("cloudflare");
	assert.equal(pip.mock.callCount(), 1);
});
